package squashfs_test

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	gosquashfs "github.com/W-Floyd/go-squashfs"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	. "github.com/W-Floyd/go-reassemble/internal/squashfstest"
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

// goZlib is of another encoder.
func goZlib(b []byte) []byte {
	var out bytes.Buffer
	w, _ := zlib.NewWriterLevel(&out, 9)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

func zl(level, window int) gosquashfs.Encoder {
	return gosquashfs.Encoder{Compressor: gosquashfs.Zlib, Release: 0x1310, Level: level, WindowBits: window}
}

func zs(release, level int) gosquashfs.Encoder {
	return gosquashfs.Encoder{Compressor: gosquashfs.Zstd, Release: release, Level: level}
}

func TestSquashFS(t *testing.T) {
	const bs = 4096
	a, b, c := prose(1, 3*bs+1700), prose(2, 2*bs), noise(3, bs+50)
	zeros := func(n int) []byte { return make([]byte, n) }
	type want map[string][]byte
	le := binary.LittleEndian
	set := func(off int, v ...byte) func([]byte) []byte {
		return func(b []byte) []byte { copy(b[off:], v); return b }
	}
	many := want{}
	for i := range 900 { // of several metadata blocks, and headers in one list
		many[fmt.Sprintf("d/%03d", i)] = prose(byte(i), 20+i%500)
	}
	three := func(m *Image) { m.File("a", a); m.File("b", b); m.File("c", c) }
	abc := want{"a": a, "b": b, "c": c}
	for _, tt := range []struct {
		name string
		make func(m *Image)
		edit func([]byte) []byte
		want want // nil if it is refused
		// packed and copied are the runs the op gives: compressed, and stored.
		packed, copied int
		params         string // of a zstdblocks@1, and otherwise it is a zlibblocks@1
	}{
		// a's end and c's are one block, and c's other one does not shrink.
		{name: "files", make: three, want: abc, packed: 6, copied: 1},
		{name: "long inodes", make: func(m *Image) { three(m); m.Extended = true }, want: abc, packed: 6, copied: 1},
		{name: "no fragments", make: func(m *Image) { three(m); m.NoFragments = true }, want: abc, packed: 6, copied: 2},
		{name: "larger blocks", make: func(m *Image) { three(m); m.Log = 17 }, want: abc, packed: 1},
		{name: "directories", make: func(m *Image) {
			m.File("etc/init/b", b)
			m.File("etc/none", nil)
			m.Symlink("etc/link", "init/b")
			m.Dir("void")
			m.Link("twin", "etc/init/b")
		}, want: want{"etc/init/b": b, "etc/none": nil, "twin": b}, packed: 2},
		{name: "duplicates", make: func(m *Image) { m.File("a", a); m.File("a2", a) }, want: want{"a": a, "a2": a}, packed: 4},
		{name: "duplicates stored twice", make: func(m *Image) { m.File("a", a); m.File("a2", a); m.Unshared = true }, want: want{"a": a, "a2": a}, packed: 7},
		{name: "holes", make: func(m *Image) {
			m.File("f", slices.Concat(zeros(bs), b[:bs], zeros(2*bs), a[:10]))
			m.File("g", zeros(3*bs))
		}, want: want{"f": slices.Concat(zeros(bs), b[:bs], zeros(2*bs), a[:10]), "g": zeros(3 * bs)}, packed: 1, copied: 1},
		{name: "many files", make: func(m *Image) {
			for p, b := range many {
				m.File(p, b)
			}
		}, want: many, packed: -1},
		{name: "options", make: func(m *Image) {
			three(m)
			m.Pack = By(zl(3, 10))
			m.Options = []byte{3, 0, 0, 0, 10, 0, 1, 0}
		}, want: abc, packed: 6, copied: 1},
		// Read, but the op does not make them.
		{name: "another level", make: func(m *Image) { three(m); m.Pack = By(zl(1, 15)) }, want: abc, copied: 1},
		{name: "another encoder", make: func(m *Image) { three(m); m.Pack = goZlib }, want: abc, copied: 1},
		{name: "padded further", make: three, edit: func(b []byte) []byte { return append(b, noise(9, 5000)...) }, want: abc, packed: 6, copied: 1},
		// The oldest release that makes the same is named.
		{name: "zstd", make: func(m *Image) { three(m); m.Encoder = zs(10405, 15) }, want: abc, packed: 6, copied: 1, params: `{"level":15,"release":10308}`},
		{name: "zstd, options", make: func(m *Image) { three(m); m.Encoder = zs(10507, 19); m.Options = []byte{19, 0, 0, 0} }, want: abc, packed: 6, copied: 1, params: `{"level":19,"release":10501}`},
		{name: "zstd, another level", make: func(m *Image) { three(m); m.Encoder = zs(10507, 1) }, want: abc, copied: 1, params: `{"level":15,"release":10600}`},

		{name: "zstd, level 23", make: func(m *Image) { three(m); m.Encoder = zs(10507, 15); m.Options = []byte{23, 0, 0, 0} }},
		{name: "zstd, options of zlib's", make: func(m *Image) { three(m); m.Encoder = zs(10507, 15); m.Options = []byte{9, 0, 0, 0, 15, 0, 1, 0} }},
		{name: "zlib blocks said to be zstd's", make: three, edit: set(20, 6)},
		{name: "no files", make: func(m *Image) { m.Dir("d") }},
		{name: "empty files only", make: func(m *Image) { m.File("d", nil) }},
		{name: "cut short", make: three, edit: func(b []byte) []byte { return b[:len(b)-4096] }},
		{name: "cut in the superblock", make: three, edit: func(b []byte) []byte { return b[:90] }},
		{name: "another version", make: three, edit: set(28, 3)},
		{name: "another compressor", make: three, edit: set(20, 4)},
		{name: "blocks of another size than said", make: three, edit: set(22, 13)},
		{name: "blocks of 2 GiB", make: three, edit: func(b []byte) []byte {
			le.PutUint32(b[12:], 1<<31)
			le.PutUint16(b[22:], 31)
			return b
		}},
		{name: "more fragments than there are", make: three, edit: set(16, 0xff, 0xff, 0xff, 0xff)},
		{name: "inodes past the end", make: three, edit: set(64, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f)},
		{name: "a negative place", make: three, edit: set(72, 0, 0, 0, 0, 0, 0, 0, 0x80)},
		{name: "a root past its block", make: three, edit: set(32, 0xff, 0xff)},
		{name: "a byte of a block wrong", make: three, edit: func(b []byte) []byte { b[96+20] ^= 0xff; return b }},
		{name: "a byte of the inodes wrong", make: func(m *Image) {
			for p, b := range many {
				m.File(p, b)
			}
		}, edit: func(b []byte) []byte { b[le.Uint64(b[64:])+100] ^= 0xff; return b }},
		{name: "a name that is a path", make: func(m *Image) { three(m); m.File("x@@y", b); m.Plain = true }, edit: func(b []byte) []byte { return rename(b, "x@@y", "x/.y") }},
		{name: "a name up", make: func(m *Image) { three(m); m.File("@@", b); m.Plain = true }, edit: func(b []byte) []byte { return rename(b, "@@", "..") }},
		{name: "a directory in itself", make: func(m *Image) { three(m); m.Dir("d"); m.Plain = true }, edit: func(b []byte) []byte {
			// The root's inode in place of d's, in the one entry of its kind.
			at := bytes.LastIndex(b, []byte("d")) - 8
			copy(b[at:], b[32:34])
			return b
		}},
		{name: "a file of 4 GiB of nothing", make: func(m *Image) { m.File("a", a[:10]); m.Plain = true }, edit: func(b []byte) []byte {
			at := int(le.Uint64(b[64:])) + 2 // of the first inode
			le.PutUint32(b[at+20:], 1<<32-1) // no fragment
			le.PutUint32(b[at+28:], 1<<32-1)
			return b
		}},
		{name: "an end past its block", make: func(m *Image) { m.File("a", a[:10]); m.Plain = true }, edit: func(b []byte) []byte {
			le.PutUint32(b[int(le.Uint64(b[64:]))+2+24:], 5)
			return b
		}},
		{name: "a fragment block not there", make: func(m *Image) { m.File("a", a[:10]); m.Plain = true }, edit: func(b []byte) []byte {
			le.PutUint32(b[int(le.Uint64(b[64:]))+2+20:], 1)
			return b
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var m Image
			tt.make(&m)
			data := m.Bytes()
			if tt.edit != nil {
				data = tt.edit(data)
			}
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
			if tt.want == nil {
				if err == nil {
					t.Errorf("listed: %+v", l)
				}
				return
			}
			if err != nil || l.Analyzer != "squashfs@3" {
				t.Fatalf("lists %+v, %v", l, err)
			}
			rs, err := st.Recipes(d.ID)
			if err != nil || len(rs) != 1 || (tt.params == "") != (rs[0].Op == "zlibblocks@1") {
				t.Fatalf("recipes %+v, %v", rs, err)
			}
			if tt.params != "" && (rs[0].Op != "zstdblocks@1" || string(rs[0].Params) != tt.params) {
				t.Errorf("%s of %s, want %s", rs[0].Op, rs[0].Params, tt.params)
			}
			got := map[string][]byte{}
			for _, e := range rs[0].Meta.Entries {
				if e.Kind == "" {
					got[e.Path] = build(rs[0].Inputs[e.Input].Ref.ID)
				} else if !strings.HasSuffix(e.Path, "#squashfs-metadata") {
					t.Errorf("lists %+v", e)
				}
			}
			for _, e := range rs[0].Meta.Empty {
				got[e.Path] = nil
			}
			for name, want := range tt.want {
				if g, ok := got[name]; !ok || !bytes.Equal(g, want) {
					t.Errorf("%s is %d bytes, want %d as it holds (listed: %v)", name, len(g), len(want), ok)
				}
			}
			if len(got) != len(tt.want) {
				t.Errorf("%d files, want %d", len(got), len(tt.want))
			}
			runs := rs[0].Inputs[1].Data
			if in := rs[0].Inputs[1].Ref; in != nil {
				runs = build(in.ID)
			}
			packed, copied := 0, 0
			for ; len(runs) > 0; runs = runs[16+16*le.Uint32(runs[12:]):] {
				if le.Uint32(runs[8:]) == 0 {
					copied++
				} else {
					packed++
				}
			}
			if tt.packed >= 0 && (packed != tt.packed || copied != tt.copied) || packed+copied == 0 {
				t.Errorf("%d blocks compressed and %d copied, want %d and %d", packed, copied, tt.packed, tt.copied)
			}
		})
	}
}

// rename changes a name in b's directories, which must be Plain.
func rename(b []byte, from, to string) []byte {
	at := bytes.LastIndex(b, []byte(from))
	copy(b[at:], to)
	return b
}
