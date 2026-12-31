package erofs_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	golz4 "github.com/W-Floyd/go-lz4/lz4"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	. "github.com/W-Floyd/go-reassemble/internal/erofstest"
	"github.com/W-Floyd/go-reassemble/ops/lz4blocks"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func noise(seed byte, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{seed}).Read(b)
	return b
}

// prose is n bytes that compress, otherwise at each level.
func prose(seed byte, n int) []byte {
	var b []byte
	words := noise(200, 4096)
	for r := noise(seed, 2*n); len(b) < n; r = r[2:] {
		at := int(r[0])*15 + int(r[1])%16
		b = append(b, words[at:at+3+int(r[1])%9]...)
	}
	return b[:n]
}

type want map[string][]byte

// check ingests data, and compares what it lists, builds and is rebuilt to. It returns how many
// blocks are compressed, and how many runs copied; nil files is a refusal.
func check(t *testing.T, data []byte, files want) (packed, copied int) {
	t.Helper()
	st := memstore.New()
	ar := reassemble.New(st, builtin.Registry(), reassemble.WithLog(t.Logf))
	defer ar.Close()
	ctx := context.Background()
	d, err := ar.Ingest(ctx, bytes.NewReader(data), reassemble.Hint{Path: "root"})
	if err != nil {
		t.Fatal(err)
	}
	build := func(h reassemble.Hash) []byte {
		var got bytes.Buffer
		if err := ar.Build(ctx, h, &got); err != nil {
			t.Error(err)
		}
		return got.Bytes()
	}
	if !bytes.Equal(build(d.ID), data) {
		t.Error("rebuilt otherwise")
	}
	l, err := st.MembersIn(ctx, d.ID, "")
	if files == nil {
		if err == nil {
			t.Errorf("listed: %+v", l)
		}
		return
	}
	if err != nil || l.Analyzer != "erofs@2" {
		t.Fatalf("lists %+v, %v", l, err)
	}
	rs, err := st.Recipes(d.ID)
	if err != nil || len(rs) != 1 || rs[0].Op != "lz4blocks@1" {
		t.Fatalf("recipes %+v, %v", rs, err)
	}
	optest.RandomRanges(t, ar, d.ID, data, 1, 20)
	got := want{}
	for _, e := range rs[0].Meta.Entries {
		if e.Kind == "" {
			got[e.Path] = build(rs[0].Inputs[e.Input].Ref.ID)
		} else if !strings.HasSuffix(e.Path, "#erofs-metadata") {
			t.Errorf("lists %+v", e)
		}
	}
	for _, e := range rs[0].Meta.Empty {
		got[e.Path] = nil
	}
	for name, b := range files {
		if g, ok := got[name]; !ok || !bytes.Equal(g, b) {
			t.Errorf("%s is %d bytes, want %d as it holds (listed: %v)", name, len(g), len(b), ok)
		}
	}
	if len(got) != len(files) {
		t.Errorf("%d files, want %d", len(got), len(files))
	}
	runs := rs[0].Inputs[1].Data
	if in := rs[0].Inputs[1].Ref; in != nil {
		runs = build(in.ID)
	}
	if err := lz4blocks.DecodeRuns(runs, func(r lz4blocks.Run) error {
		if r.Size > 0 {
			packed++
		} else {
			copied++
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
	return packed, copied
}

func TestEROFS(t *testing.T) {
	a, b, c := prose(1, 90_000), prose(2, 8*Block), noise(3, Block+50)
	big := prose(4, 700_000)
	holed := slices.Concat(make([]byte, 3*Block), a[:Block], make([]byte, 40*Block), a[:10])
	abc := want{"a": a, "b": b, "c": c}
	three := func(m *Image) { m.File("a", a); m.File("b", b); m.File("c", c) }
	le := binary.LittleEndian
	many := want{}
	for i := range 900 { // of names over several blocks
		many[fmt.Sprintf("d/%03d", i)] = prose(byte(i), 20+i%500)
	}
	super := func(off int, v ...byte) func(*Image, []byte) []byte {
		return func(_ *Image, b []byte) []byte { copy(b[1024+off:], v); return b }
	}
	// in changes the inode of a path.
	in := func(p string, off int, v ...byte) func(*Image, []byte) []byte {
		return func(m *Image, b []byte) []byte { copy(b[m.At[p]+off:], v); return b }
	}
	rename := func(from, to string) func(*Image, []byte) []byte {
		return func(_ *Image, b []byte) []byte { copy(b[bytes.LastIndex(b, []byte(from)):], to); return b }
	}
	for _, tt := range []struct {
		name string
		make func(m *Image)
		edit func(*Image, []byte) []byte
		want want // nil if it is refused
		// packed and copied are the runs the op gives; packed -1 is some of each kind.
		packed, copied int
	}{
		{name: "files", make: three, want: abc, packed: -1},
		{name: "a full index", make: func(m *Image) { three(m); m.Full = true }, want: abc, packed: -1},
		{name: "a compact index of pairs", make: func(m *Image) { three(m); m.Wide = true }, want: abc, packed: -1},
		{name: "large clusters", make: func(m *Image) { three(m); m.File("big", big); m.Clusters = 16 }, want: want{"a": a, "b": b, "c": c, "big": big}, packed: -1},
		{name: "large clusters, of pairs", make: func(m *Image) { m.File("big", big); m.File("c", c); m.Clusters = 3; m.Wide = true }, want: want{"big": big, "c": c}, packed: -1},
		{name: "large clusters, a full index", make: func(m *Image) { m.File("big", big); m.File("c", c); m.Clusters = 5; m.Full = true }, want: want{"big": big, "c": c}, packed: -1},
		{name: "long inodes, with attributes", make: func(m *Image) { three(m); m.Extended = true; m.Attrs = 28 }, want: abc, packed: -1},
		{name: "stored", make: func(m *Image) { three(m); m.Stored = true }, want: abc, copied: 5},
		{name: "stored, their ends in blocks", make: func(m *Image) { three(m); m.Stored = true; m.NoInline = true }, want: abc, copied: 3},
		{name: "chunks", make: func(m *Image) { three(m); m.File("a2", a); m.File("h", holed); m.Chunk = 1 }, want: want{"a": a, "b": b, "c": c, "a2": a, "h": holed}, copied: 4},
		{name: "large chunks, by device", make: func(m *Image) { three(m); m.File("h", holed); m.Chunk = 4; m.Slots = true }, want: want{"a": a, "b": b, "c": c, "h": holed}, copied: 5},
		{name: "directories", make: func(m *Image) {
			m.File("etc/init/b", b)
			m.File("etc/none", nil)
			m.Symlink("etc/link", "init/b")
			m.Dir("void")
			m.Link("twin", "etc/init/b")
		}, want: want{"etc/init/b": b, "etc/none": nil, "twin": b}, packed: 7},
		{name: "many files", make: func(m *Image) {
			m.Stored = true
			for p, b := range many {
				m.File(p, b)
			}
		}, want: many, copied: 900},
		{name: "zeros", make: func(m *Image) { m.File("z", make([]byte, 300_000)) }, want: want{"z": make([]byte, 300_000)}, packed: 1},
		{name: "the fast compressor", make: func(m *Image) { three(m); m.Pack = LZ4(golz4.V1_9_4, 0) }, want: abc, packed: -1},
		{name: "level 12", make: func(m *Image) { three(m); m.Pack = LZ4(golz4.V1_9_4, 12) }, want: abc, packed: -1},
		{name: "an older release", make: func(m *Image) { three(m); m.Pack = LZ4(golz4.V1_8_2, 9) }, want: abc, packed: -1},
		{name: "padded further", make: three, edit: func(_ *Image, b []byte) []byte { return append(b, noise(9, 5000)...) }, want: abc, packed: -1},
		// Read, but the op does not make it: it starts with two literals where the library has one.
		{name: "another encoder", make: func(m *Image) {
			m.File("z", bytes.Repeat([]byte{7}, 60_000))
			m.Pack = func(p []byte, _ int) ([]byte, int) {
				n := len(p) - 5 - 2 - 4 - 15
				out := append([]byte{0x2f, 7, 7, 1, 0}, bytes.Repeat([]byte{255}, n/255)...)
				return append(append(out, byte(n%255), 0x50), 7, 7, 7, 7, 7), len(p)
			}
		}, want: want{"z": bytes.Repeat([]byte{7}, 60_000)}},

		{name: "no files", make: func(m *Image) { m.Dir("d") }},
		{name: "empty files only", make: func(m *Image) { m.File("d", nil) }},
		{name: "cut short", make: three, edit: func(_ *Image, b []byte) []byte { return b[:len(b)-Block] }},
		{name: "cut in the superblock", make: three, edit: func(_ *Image, b []byte) []byte { return b[:1100] }},
		{name: "a feature not known", make: three, edit: super(80, 1, 1)},
		{name: "ends packed together", make: three, edit: super(80, 0x21)},
		{name: "blocks at their clusters' starts", make: three, edit: super(80, 0)},
		{name: "blocks of 2 GiB", make: three, edit: super(12, 31)},
		{name: "several devices", make: three, edit: super(86, 1)},
		{name: "inodes past the end", make: three, edit: super(40, 0xff, 0xff, 0xff, 0xff)},
		{name: "a root past the end", make: three, edit: super(14, 0xff, 0xff)},
		{name: "a root that is a file", make: three, edit: func(m *Image, b []byte) []byte {
			le.PutUint16(b[1024+14:], uint16((m.At["a"]-m.At[""])/32+int(le.Uint16(b[1024+14:]))))
			return b
		}},
		{name: "another compressor", make: three, edit: in("a", 32+6, 1)},
		{name: "an end in its inode", make: three, edit: in("a", 32+4, 8)},
		{name: "a layout not known", make: three, edit: in("a", 0, 5<<1)},
		{name: "a file of 4 GiB", make: three, edit: in("a", 8, 0xff, 0xff, 0xff, 0xff)},
		{name: "a long file of 1<<62", make: func(m *Image) { three(m); m.Extended = true }, edit: in("a", 8, 0, 0, 0, 0, 0, 0, 0, 0x40)},
		{name: "a stored file past the end", make: func(m *Image) { three(m); m.Stored = true }, edit: in("a", 16, 0xf0, 0xff, 0xff, 0xff)},
		{name: "a stored file on the superblock", make: func(m *Image) { three(m); m.Stored = true }, edit: in("a", 16, 0, 0, 0, 0)},
		{name: "chunks of 1<<43", make: func(m *Image) { three(m); m.Chunk = 1 }, edit: in("a", 16, 31)},
		{name: "a chunk on another device", make: func(m *Image) { three(m); m.Chunk = 1; m.Slots = true }, edit: in("a", 32+2, 1)},
		{name: "a chunk past the end", make: func(m *Image) { three(m); m.Chunk = 1 }, edit: in("a", 32, 0xf0, 0xff, 0xff, 0xff)},
		{name: "a first cluster that is no head", make: func(m *Image) { three(m); m.Full = true }, edit: in("a", 32+16, 2)},
		{name: "a first cluster starting within", make: func(m *Image) { three(m); m.Full = true }, edit: in("a", 32+16+2, 9)},
		{name: "a cluster starting past its size", make: func(m *Image) { three(m); m.Full = true }, edit: in("a", 32+16+8, 1, 0, 0, 0x20, 1, 0, 0, 0)},
		{name: "a cluster past the end", make: func(m *Image) { three(m); m.Full = true }, edit: in("a", 32+16+4, 0xff, 0xff, 0xff, 0xff)},
		{name: "a block of zeros", make: three, edit: func(_ *Image, b []byte) []byte { clear(b[Block : 2*Block]); return b }},
		{name: "a name that is a path", make: func(m *Image) { three(m); m.File("x@@y", b) }, edit: rename("x@@y", "x/.y")},
		{name: "a name up in a path", make: func(m *Image) { three(m); m.File("@@@@", b) }, edit: rename("@@@@", "../a")},
		{name: "a name of zeros", make: func(m *Image) { three(m); m.File("@@", b) }, edit: rename("@@", "\x00\x00")},
		{name: "a directory in itself", make: func(m *Image) { three(m); m.File("d/f", b) }, edit: func(m *Image, b []byte) []byte {
			// The root's number in place of d's, in the last of its entries.
			at := bytes.LastIndex(b[:m.At["a"]], []byte("...abcd")) - 12
			clear(b[at : at+8])
			return b
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var m Image
			tt.make(&m)
			data := m.Bytes()
			if tt.edit != nil {
				data = tt.edit(&m, data)
			}
			packed, copied := check(t, data, tt.want)
			if tt.packed < 0 && (packed < 5 || copied < 1) || tt.packed >= 0 && (packed != tt.packed || copied != tt.copied) {
				t.Errorf("%d blocks compressed and %d copied, want %d and %d", packed, copied, tt.packed, tt.copied)
			}
		})
	}
}

// TestShown: each file is shown where it lies in the image, under way and then done, compressed or
// not, and the image is worked through only once its files are stored.
func TestShown(t *testing.T) {
	for _, tt := range []struct {
		name   string
		stored bool
		want   []string
	}{
		{"compressed", false, []string{"a: 1 under way, 0 done, at 50", "b: 1 under way, 1 done, at 71", "c: 1 under way, 2 done, at 86"}},
		// Of two places: its blocks, and its end behind its inode.
		{"stored", true, []string{"a: 2 under way, 0 done, at 0", "b: 2 under way, 2 done, at 44", "c: 2 under way, 4 done, at 75"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := Image{Stored: tt.stored}
			m.File("a", prose(1, 90_000))
			m.File("b", prose(2, 60_000))
			m.File("c", noise(3, 50_000))
			data := m.Bytes()
			var ar *reassemble.Archive
			var got []string
			ar = reassemble.New(memstore.New(), builtin.Registry(), reassemble.WithProgressMin(1), reassemble.WithConcurrency(1), reassemble.WithObserver(func(e reassemble.Event) {
				s, ok := e.(reassemble.Stored)
				if !ok || len(s.Path) != 1 {
					return
				}
				at := int64(-1)
				for _, k := range ar.Tasks() {
					if k.Name == "erofs@2" {
						at = k.Done * 100 / k.Total
					}
				}
				for _, c := range ar.Chunks(nil) {
					if c.Name != "erofs@2" {
						continue
					}
					n := map[reassemble.ChunkState]int{}
					for _, x := range c.States {
						n[x]++
					}
					got = append(got, fmt.Sprintf("%s: %d under way, %d done, at %d", s.Path, n[reassemble.ChunkActive], n[reassemble.ChunkDone], at))
				}
			}))
			defer ar.Close()
			if _, err := ar.Ingest(t.Context(), bytes.NewReader(data), reassemble.Hint{Path: "system.img"}); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("%q, want %q", got, tt.want)
			}
		})
	}
}

// TestMkfs reads what mkfs.erofs writes, each way it can, and has every block made again.
func TestMkfs(t *testing.T) {
	mkfs, err := exec.LookPath("mkfs.erofs")
	if err != nil {
		t.Skip("no mkfs.erofs")
	}
	src := t.TempDir()
	files := want{
		"a": prose(1, 90_000), "big": prose(4, 3_000_000), "c": noise(3, Block+50), "bin/none": nil, "bin/tiny": []byte("tiny"),
		"bin/zeros":  slices.Concat(make([]byte, 40_000), []byte("x"), make([]byte, 700_000)),
		"bin/blocks": prose(2, 16*Block), "bin/mixed": slices.Concat(prose(5, 50_000), noise(6, 50_000), prose(7, 200_001)),
	}
	for i := range 400 {
		files[fmt.Sprintf("d/%03d", i)] = prose(byte(i), 20+i*17)
	}
	for p, b := range files {
		p = filepath.Join(src, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(src, "a"), filepath.Join(src, "bin/twin")); err != nil {
		t.Fatal(err)
	}
	files["bin/twin"] = files["a"]
	for _, args := range []string{
		"", "-Eforce-inode-extended", "--chunksize=4096", "--chunksize=65536",
		"-zlz4", "-zlz4hc", "-zlz4hc,1", "-zlz4hc,3", "-zlz4hc,6", "-zlz4hc,12",
		"-zlz4hc -Elegacy-compress", "-zlz4hc -Eforce-inode-extended",
		"-zlz4hc -C8192", "-zlz4hc -C65536", "-zlz4hc -C65536 -Elegacy-compress", "-zlz4 -C262144",
	} {
		t.Run(args, func(t *testing.T) {
			img := filepath.Join(t.TempDir(), "img")
			if out, err := exec.Command(mkfs, append(strings.Fields(args), "-x-1", "-T0", img, src)...).CombinedOutput(); err != nil {
				t.Skipf("it cannot: %v\n%.300s", err, out[max(0, len(out)-300):])
			}
			data, err := os.ReadFile(img)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(args, "-z") && data[1024+80]&1 == 0 {
				t.Skip("blocks at the start of their clusters")
			}
			if packed, copied := check(t, data, files); copied == 0 || (packed == 0) == strings.Contains(args, "-z") {
				t.Errorf("%d blocks compressed and %d copied", packed, copied)
			}
		})
	}
}
