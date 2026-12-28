package zlibseq_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

var six = zlib.Params{Level: 6, WindowBits: 15, MemLevel: 8}

func pack(t testing.TB, b []byte, p zlib.Params) []byte {
	t.Helper()
	z, err := zlib.Deflate(nil, b, p)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

// words is n bytes that compress about threefold.
func words(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 1))
	b := make([]byte, 0, n+16)
	for len(b) < n {
		b = binary.AppendUvarint(append(b, "street of "[r.IntN(8):]...), r.Uint64N(5000))
	}
	return b[:n]
}

func noise(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 2))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// hafz is plain as a HAFZ file of blocks of block bytes, block i compressed by of(i).
func hafz(t testing.TB, plain []byte, block int, of func(i int) zlib.Params) []byte {
	t.Helper()
	le := binary.LittleEndian
	n := (len(plain) + block - 1) / block
	b := append([]byte("HAFZ"), 0x74, 0x27, 0, 0)
	b = le.AppendUint64(b, uint64(len(plain)))
	b = le.AppendUint16(b, uint16(n))
	b = le.AppendUint16(b, uint16(block/2))
	b = le.AppendUint16(b, 1)
	b = le.AppendUint16(b, uint16(n>>16))
	b = append(b, make([]byte, 8+6*n)...)
	for i := range n {
		for align := 4; len(b)%align != 0 || i == 0 && len(b)%8 != 0; {
			b = append(b, 0)
		}
		z := pack(t, plain[i*block:min((i+1)*block, len(plain))], of(i))
		le.PutUint32(b[32+6*i:], uint32(len(b)/4))
		le.PutUint16(b[36+6*i:], uint16(len(z)))
		b = append(b, z...)
	}
	return b
}

func always(p zlib.Params) func(int) zlib.Params { return func(int) zlib.Params { return p } }

// recipeOf is the recipe ar has for h, nil if none.
func recipeOf(t *testing.T, st reassemble.Store, h reassemble.Hash) *reassemble.Recipe {
	t.Helper()
	rs, err := st.Recipes(h)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) == 0 {
		return nil
	}
	return rs[0]
}

func TestHAFZ(t *testing.T) {
	le := binary.LittleEndian
	plain := words(1, 300_000)
	good := hafz(t, plain, 4096, always(six)) // 74 blocks
	edit := func(f func(b []byte) []byte) []byte { return f(slices.Clone(good)) }
	entry := func(b []byte, i int) []byte { return b[32+6*i:] }
	offOf := func(i int) int { return 4 * int(le.Uint32(entry(good, i))) }
	lenOf := func(i int) int { return int(le.Uint16(entry(good, i)[4:])) }
	padded := slices.IndexFunc(make([]int, 73), func(int) bool { return true })
	for offOf(padded)+lenOf(padded) == offOf(padded+1) {
		padded++
	}
	nine := zlib.Params{Level: 9, WindowBits: 15, MemLevel: 8}
	one := zlib.Params{Level: 1, WindowBits: 15, MemLevel: 8}
	bomb := hafz(t, make([]byte, 40<<20), 65536, always(nine))
	random := words(2, 40*4096)
	copy(random[4096:], noise(3, 4096)) // a block that only grows
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	if err := tw.WriteHeader(&tar.Header{Name: "member", Mode: 0o644, Size: 50_000}); err != nil {
		t.Fatal(err)
	}
	tw.Write(words(5, 50_000))
	tw.Close()
	many := hafz(t, bytes.Repeat([]byte{1, 2}, 70_000), 2, always(six))
	for _, tt := range []struct {
		name  string
		data  []byte
		plain []byte // nil if it is left whole
	}{
		{"4 KiB blocks", good, plain},
		{"32 KiB blocks", hafz(t, plain, 32768, always(six)), plain},
		{"whole blocks", hafz(t, plain[:8*4096], 4096, always(six)), plain[:8*4096]},
		{"one block", hafz(t, plain[:100], 4096, always(six)), plain[:100]},
		{"of a tar", hafz(t, tb.Bytes(), 4096, always(six)), tb.Bytes()},
		{"level 1", hafz(t, plain, 4096, always(one)), plain},
		{"more than 65,535 blocks", many, bytes.Repeat([]byte{1, 2}, 70_000)},
		{"a block that does not compress", hafz(t, random, 4096, always(six)), random},
		{"some blocks by another level", hafz(t, plain, 4096, func(i int) zlib.Params {
			if i%9 == 4 || i == 73 {
				return one
			}
			return six
		}), plain},

		{"most blocks by turns of levels", hafz(t, plain, 4096, func(i int) zlib.Params {
			if i > 16 && i%2 == 0 {
				return one
			}
			return six
		}), nil},
		{"more blocks than the file has room for", edit(func(b []byte) []byte { le.PutUint16(b[22:], 0xffff); return b }), nil},
		{"a plain size of all ones", edit(func(b []byte) []byte { le.PutUint64(b[8:], 1<<64-1); return b }), nil},
		{"a plain size one more", edit(func(b []byte) []byte { le.PutUint64(b[8:], 300_001); return b }), nil},
		{"a plain size one less", edit(func(b []byte) []byte { le.PutUint64(b[8:], 299_999); return b }), nil},
		{"a plain size of fewer blocks", edit(func(b []byte) []byte { le.PutUint64(b[8:], 72*4096); return b }), nil},
		{"no blocks", edit(func(b []byte) []byte { le.PutUint16(b[16:], 0); return b }), nil},
		{"blocks of nothing", edit(func(b []byte) []byte { le.PutUint16(b[18:], 0); return b }), nil},
		{"blocks half as large", edit(func(b []byte) []byte { le.PutUint16(b[18:], 1024); return b }), nil},
		{"an offset past the end", edit(func(b []byte) []byte { le.PutUint32(entry(b, 5), uint32(len(b)/4+1)); return b }), nil},
		{"an offset of all ones", edit(func(b []byte) []byte { le.PutUint32(entry(b, 73), 1<<32-1); return b }), nil},
		{"an offset in the index", edit(func(b []byte) []byte { le.PutUint32(entry(b, 0), 8); return b }), nil},
		{"an offset within the block before", edit(func(b []byte) []byte { le.PutUint32(entry(b, 5), uint32(offOf(4)/4+1)); return b }), nil},
		{"offsets that go backwards", edit(func(b []byte) []byte {
			x := [6]byte(entry(b, 5))
			copy(entry(b, 5), entry(b, 6)[:6])
			copy(entry(b, 6), x[:])
			return b
		}), nil},
		{"two blocks at one offset", edit(func(b []byte) []byte { copy(entry(b, 5), entry(b, 4)[:6]); return b }), nil},
		{"a length past the end", edit(func(b []byte) []byte { le.PutUint16(entry(b, 73)[4:], 0xffff); return b }), nil},
		{"a length one less", edit(func(b []byte) []byte { le.PutUint16(entry(b, 5)[4:], uint16(lenOf(5)-1)); return b }), nil},
		{"a length of nothing", edit(func(b []byte) []byte { le.PutUint16(entry(b, 5)[4:], 0); return b }), nil},
		{"a byte of the padding", edit(func(b []byte) []byte { b[offOf(padded)+lenOf(padded)] = 1; return b }), nil},
		{"a byte of a stream", edit(func(b []byte) []byte { b[offOf(40)+99] ^= 1; return b }), nil},
		{"a byte after the last stream", append(slices.Clone(good), 0), nil},
		{"the last byte cut off", good[:len(good)-1], nil},
		{"the index cut short", good[:32+6*70], nil},
		{"the header alone", good[:32], nil},
		{"a header cut short", good[:31], nil},
		{"the magic alone", good[:4], nil},
		{"encrypted past its magic", append([]byte("HAFZ"), noise(4, 100_000)...), nil},
		{"a bomb", bomb, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			st := memstore.New()
			ar := reassemble.New(st, builtin.Registry(), reassemble.WithRebuildAll(true))
			defer ar.Close()
			d, err := ar.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "a/found.mpdz"})
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := ar.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Fatalf("got %d bytes back, %v", got.Len(), err)
			}
			r := recipeOf(t, st, d.ID)
			if tt.plain == nil {
				if r != nil {
					t.Fatalf("decomposed by %s", r.Op)
				}
				return
			}
			if r == nil || r.Op != "zlibseq@1" {
				t.Fatalf("recipe %+v, want zlibseq@1's", r)
			}
			if es := r.Meta.Entries; len(es) != 1 || es[0].Path != "found.mpd" || es[0].Input != 0 {
				t.Errorf("lists %+v, want the plain file", es)
			}
			got.Reset()
			if err := ar.Build(ctx, r.Inputs[0].Ref.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.plain) {
				t.Errorf("the plain file is %d bytes, want %d as they are (%v)", got.Len(), len(tt.plain), err)
			}
			if in := recipeOf(t, st, r.Inputs[0].Ref.ID); (in != nil) != (tt.name == "of a tar") {
				t.Errorf("the plain file's recipe is %+v", in)
			}
			optest.RandomRanges(t, ar, d.ID, tt.data, 1, 30)
		})
	}
}
