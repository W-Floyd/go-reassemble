package zlibseq_test

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	stdzlib "compress/zlib"
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/zlibseq"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// tiles is n bytes of plain text in streams of about 3 KB, by of(i), each after gap(i), and
// the plain text of those by six.
func tiles(t testing.TB, n int, of func(i int) zlib.Params, gap func(i, plain int) []byte) (file, sixes []byte) {
	t.Helper()
	// Lines a store's zstd finds again from tile to tile, as zlib cannot.
	lines := make([][]byte, 200)
	for i := range lines {
		lines[i] = words(uint64(100+i), 300)
	}
	for i, at := 0, 0; at < n; i++ {
		var plain []byte
		for k := range 8 + i%5 {
			plain = append(append(plain, lines[(i*37+k*k*11)%len(lines)]...), byte(i), byte(i>>8))
		}
		p := of(i)
		file = append(append(file, gap(i, len(plain))...), pack(t, plain, p)...)
		if p == six {
			sixes = append(sixes, plain...)
		}
		at += len(plain)
	}
	return file, sixes
}

func TestScan(t *testing.T) {
	nine := zlib.Params{Level: 9, WindowBits: 15, MemLevel: 8}
	lengths := func(i, plain int) []byte { return binary.LittleEndian.AppendUint32(nil, uint32(plain)) }
	none := func(int, int) []byte { return nil }
	const n = 8 << 20
	b, plain := tiles(t, n, always(six), lengths)
	small, smallPlain := tiles(t, 1<<20, always(six), lengths)
	two, sixes := tiles(t, n, func(i int) zlib.Params {
		if i%10 == 3 {
			return nine
		}
		return six
	}, lengths)
	bare, _ := tiles(t, n, always(six), none)
	join := func(bs ...[]byte) []byte { return slices.Concat(bs...) }

	// What inflates past what the op takes, or past what a file may: left where it is.
	huge := pack(t, bytes.Repeat([]byte("all alike "), 1<<20), six)
	bombs := bytes.Repeat(pack(t, make([]byte, 1<<20), nine), 1500)
	var dict bytes.Buffer
	dw, err := stdzlib.NewWriterLevelDict(&dict, 6, []byte("street of "))
	if err != nil {
		t.Fatal(err)
	}
	dw.Write(words(9, 3000))
	dw.Close()
	header := bytes.Repeat([]byte{0x78, 0x9c, 'x', 0x78, 0x01, 0x78, 0xda}, 1000)

	png := []byte("\x89PNG\r\n\x1a\n")
	for off := 0; off < len(b); off += 1 << 20 {
		c := join([]byte("IDAT"), b[off:min(off+1<<20, len(b))])
		png = binary.BigEndian.AppendUint32(png, uint32(len(c)-4))
		png = binary.BigEndian.AppendUint32(append(png, c...), crc32.ChecksumIEEE(c))
	}
	var gz, zp bytes.Buffer
	gw := gzip.NewWriter(&gz)
	gw.Write(b)
	gw.Close()
	zw := zip.NewWriter(&zp)
	for i := range 3 {
		m, _ := zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprint(i), Method: zip.Store})
		m.Write(words(uint64(i), 700_000))
	}
	zw.Close()

	for _, tt := range []struct {
		name  string
		data  []byte
		plain []byte // nil if it is left whole, or another analyzer's
		op    string // the other's
	}{
		{"a length before each", b, plain, ""},
		{"after a long header", join(noise(1, 700_000), b), plain, ""},
		{"after a header like streams'", join(header, b), plain, ""},
		{"bytes after the last", join(b, noise(2, 5000)), plain, ""},
		{"the last cut off by the end", join(b, small[:len(small)-9]), join(plain, smallPlain)[:len(plain)+len(smallPlain)-lastPlain(t, small)], ""},
		{"random bytes with headers in the middle", join(b, noise(3, 1<<20), header, small), join(plain, smallPlain), ""},
		{"streams of nothing", join(b, bytes.Repeat(pack(t, nil, six), 100)), plain, ""},
		{"one that needs a dictionary", join(b, dict.Bytes(), small), join(plain, smallPlain), ""},
		{"a tenth by another level", two, sixes, ""},
		{"one too large", join(b, huge, small), join(plain, smallPlain), ""},
		{"a stream over where parts meet", join(noise(4, 1<<20-1000), b), plain, ""},
		{"a stream in a stream", join(b, pack(t, small[4:], zlib.Params{Level: 0, WindowBits: 15, MemLevel: 8}), small), nil, "any"},

		{"nothing but streams' headers", bytes.Repeat(header, 300), nil, ""},
		{"random bytes", noise(5, 3<<20), nil, ""},
		{"a few streams", join(noise(6, 1<<20), b[:20_000], noise(7, 1<<20)), nil, ""},
		{"of what zlib does better with than a store", func() []byte { // by 8%
			f := []byte("x")
			for i := range 300 {
				f = append(f, pack(t, runs(uint64(i), 30_000), six)...)
			}
			return f
		}(), nil, ""},
		{"a bomb", append([]byte("x"), bombs...), nil, ""},
		{"by an encoder not zlib", func() []byte {
			f := []byte("x")
			for i := range 1500 {
				var z bytes.Buffer
				w := stdzlib.NewWriter(&z)
				w.Write(words(uint64(i), 3000))
				w.Close()
				f = append(f, z.Bytes()...)
			}
			return f
		}(), nil, ""},

		{"a PNG", png, nil, ""},
		{"a gzip", gz.Bytes(), nil, "splice@1"},
		{"a zip", zp.Bytes(), nil, "splice@1"},
		{"streams and nothing else: zlib-stream's", bare[:1<<20], nil, "any"},
		{"HAFZ", hafz(t, words(8, 3<<20), 4096, always(six)), nil, "zlibseq@1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			reg := builtin.Registry()
			if err := reg.RegisterAnalyzer(zlibseq.Scan{}, -1); err != nil {
				t.Fatal(err)
			}
			st := memstore.New()
			ar := reassemble.New(st, reg, reassemble.WithRebuildAll(true))
			defer ar.Close()
			d, err := ar.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "a/map.bin"})
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := ar.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Fatalf("got %d bytes back, %v", got.Len(), err)
			}
			r := recipeOf(t, st, d.ID)
			by := ""
			if r != nil {
				by = r.Meta.Analyzer
			}
			switch {
			case tt.op == "any":
				return
			case tt.plain == nil:
				if by == "zlibseq-scan@1" || (r == nil) != (tt.op == "") || r != nil && r.Op != tt.op {
					t.Fatalf("decomposed by %q, want op %q", by, tt.op)
				}
				return
			case by != "zlibseq-scan@1":
				t.Fatalf("decomposed by %q", by)
			}
			if len(r.Meta.Entries) > 0 {
				t.Errorf("lists %+v: they are no files", r.Meta.Entries)
			}
			got.Reset()
			if err := ar.Build(ctx, r.Inputs[0].Ref.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.plain) {
				t.Errorf("plain text of %d bytes, want %d (%v)", got.Len(), len(tt.plain), err)
			}
			optest.RandomRanges(t, ar, d.ID, tt.data, 1, 20)
		})
	}
}

// runs is n bytes in runs of up to six of the same.
func runs(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 3))
	b := make([]byte, 0, n+6)
	for len(b) < n {
		b = append(b, bytes.Repeat([]byte{byte(r.IntN(8))}, 1+r.IntN(6))...)
	}
	return b[:n]
}

// lastPlain is the plain length of the last of small's streams.
func lastPlain(t *testing.T, small []byte) int {
	t.Helper()
	at := 0
	f, err := zlib.NewInflater()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	for at < len(small) {
		out, used, err := f.InflatePrefix(nil, small[at+4:], 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		at += 4 + used
		n = len(out)
	}
	return n
}
