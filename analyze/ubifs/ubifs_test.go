package ubifs_test

import (
	"bytes"
	"context"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/W-Floyd/go-lzo"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	. "github.com/W-Floyd/go-reassemble/internal/ubifstest"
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

const (
	dir = 0o040755
	reg = 0o100644
)

func TestUBIFS(t *testing.T) {
	a, b, c := prose(1, 50_000), prose(2, 3*Block), noise(3, 10_000)
	kernel := LZOBy(lzo.Encoder{Variant: lzo.Variant1v15})
	older := LZOBy(lzo.Encoder{Variant: lzo.Variant1, Build: lzo.BuildOld})
	lits := bytes.Repeat([]byte("ab"), 100)
	zeros := func(n int) []byte { return make([]byte, n) }
	type want map[string][]byte
	for _, tt := range []struct {
		name string
		make func(m *Image)
		cut  int  // of the image's end
		want want // nil if it is refused
		// packed and copied are the runs the op gives: compressed, and stored.
		packed, copied int
	}{
		{name: "one file", make: func(m *Image) { m.File(1, "a", 9, a, LZO(8)) }, want: want{"a": a}, packed: 13},
		{name: "level 9", make: func(m *Image) { m.File(1, "a", 9, a, LZO(9)) }, want: want{"a": a}, packed: 13},
		{name: "level 1", make: func(m *Image) { m.File(1, "a", 9, a, LZO(1)) }, want: want{"a": a}, packed: 13},
		{name: "packed and stored", make: func(m *Image) {
			m.File(1, "a", 9, a, LZO(8))
			m.File(1, "c", 10, c, Stored)
		}, want: want{"a": a, "c": c}, packed: 13, copied: 3},
		{name: "directories", make: func(m *Image) {
			m.Inode(5, dir, 0)
			m.Entry(1, "etc", 5)
			m.Inode(6, dir, 0)
			m.Entry(5, "init", 6)
			m.File(6, "b", 9, b, LZO(8))
			m.File(5, "none", 10, nil, nil)
			m.Inode(11, 0o120777, 4)
			m.Entry(1, "link", 11)
			m.Entry(1, "twin", 9)
		}, want: want{"etc/init/b": b, "twin": b, "etc/none": nil}, packed: 3},
		{name: "a block no compressor packs so", make: func(m *Image) {
			m.File(1, "b", 9, b, LZO(8))
			m.File(1, "lits", 10, lits, Literals)
		}, want: want{"b": b, "lits": lits}, packed: 3},
		{name: "by the kernel", make: func(m *Image) { m.File(1, "a", 9, a, kernel) }, want: want{"a": a}, packed: 13},
		{name: "by an older kernel", make: func(m *Image) { m.File(1, "a", 9, a, older) }, want: want{"a": a}, packed: 13},
		{name: "made at level 9, then written by two kernels", make: func(m *Image) {
			for i := range byte(30) {
				m.File(1, string('a'+rune(i)), 100+uint32(i), prose(i, 9*Block), LZO(9))
			}
			m.File(1, "A", 9, a, kernel)
			m.File(1, "B", 10, b, older)
			m.File(1, "C", 11, lits, Literals)
			m.File(1, "D", 12, c, Stored)
			m.Data(100, 4, b[:Block], kernel)
		}, want: func() want {
			w := want{"A": a, "B": b, "C": lits, "D": c}
			for i := range byte(30) {
				w[string('a'+rune(i))] = prose(i, 9*Block)
			}
			copy(w["a"][4*Block:], b[:Block])
			return w
		}(), packed: 270 + 13 + 3, copied: 3},
		{name: "zlib and zstd", make: func(m *Image) {
			m.File(1, "a", 9, a, Zlib)
			m.File(1, "b", 10, b, Zstd)
		}, want: want{"a": a, "b": b}},
		{name: "holes", make: func(m *Image) {
			m.Data(9, 1, b[:Block], LZO(8))
			m.Data(9, 3, b[:100], LZO(8))
			m.Inode(9, reg, 6*Block)
			m.Entry(1, "f", 9)
			m.Inode(10, reg, 5)
			m.Entry(1, "g", 10)
		}, want: want{"f": slices.Concat(zeros(Block), b[:Block], zeros(Block), b[:100], zeros(3*Block-100)), "g": zeros(5)}, packed: 2},
		{name: "written again", make: func(m *Image) {
			m.File(1, "b", 9, b, LZO(8))
			m.Data(9, 1, a[:Block], LZO(8))
		}, want: want{"b": slices.Concat(b[:Block], a[:Block], b[2*Block:])}, packed: 3},
		{name: "removed and renamed", make: func(m *Image) {
			m.File(1, "a", 9, a, LZO(8))
			m.File(1, "b", 10, b, LZO(8))
			m.Entry(1, "a", 0)
			m.Entry(1, "b", 0)
			m.Entry(1, "b2", 10)
		}, want: want{"b2": b}, packed: 3},
		{name: "truncated, then longer", make: func(m *Image) {
			m.File(1, "b", 9, b, LZO(8))
			m.Truncate(9, 3*Block, Block)
			m.Data(9, 2, a[:Block], LZO(8))
			m.Inode(9, reg, 3*Block)
		}, want: want{"b": slices.Concat(b[:Block], zeros(Block), a[:Block])}, packed: 2},
		{name: "cut inside a block", make: func(m *Image) {
			m.File(1, "b", 9, b, LZO(8))
			m.Inode(9, reg, Block+77)
		}, want: want{"b": b[:Block+77]}, packed: 1},
		{name: "an eraseblock cut short", make: func(m *Image) { m.File(1, "b", 9, b, LZO(8)) }, cut: 50_001, want: want{"b": b}, packed: 3},
		{name: "many files", make: func(m *Image) {
			for i := range byte(100) {
				m.File(1, string([]byte{'a' + i/10, 'a' + i%10}), 100+uint32(i), prose(i, 9000), LZO(8))
			}
		}, want: func() want {
			w := want{}
			for i := range byte(100) {
				w[string([]byte{'a' + i/10, 'a' + i%10})] = prose(i, 9000)
			}
			return w
		}(), packed: 300},

		{name: "no files", make: func(m *Image) { m.Inode(5, dir, 0); m.Entry(1, "d", 5) }},
		{name: "encrypted", make: func(m *Image) { m.Flags = 0x10; m.File(1, "a", 9, a, LZO(8)) }},
		{name: "a directory in itself", make: func(m *Image) {
			m.File(1, "a", 9, a, LZO(8))
			m.Inode(5, dir, 0)
			m.Entry(1, "d", 5)
			m.Entry(5, "d", 5)
		}},
		{name: "a name that is a path", make: func(m *Image) { m.File(1, "../a", 9, a, LZO(8)) }},
		{name: "many bytes declared", make: func(m *Image) { m.Inode(9, reg, 1<<40); m.Entry(1, "a", 9) }},
		{name: "a negative size", make: func(m *Image) { m.Inode(9, reg, -1); m.Entry(1, "a", 9) }},
		{name: "a block of another size", make: func(m *Image) {
			p, how := LZO(8)(b[:Block])
			m.File(1, "b", 9, b, LZO(8))
			m.Payload(9, 0, Block-1, p, how)
		}},
		{name: "a block past its size", make: func(m *Image) {
			m.File(1, "b", 9, b, LZO(8))
			m.Payload(9, 0, 1<<30, noise(1, 50), 0)
		}},
		{name: "a block that is no LZO", make: func(m *Image) {
			m.File(1, "b", 9, b, LZO(8))
			m.Payload(9, 1, Block, noise(5, 900), 1)
		}},
		{name: "an unknown compression", make: func(m *Image) {
			m.File(1, "b", 9, b, LZO(8))
			m.Payload(9, 1, 50, noise(5, 50), 7)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var m Image
			m.Inode(1, dir, 0)
			tt.make(&m)
			data := m.Bytes()
			data = data[:len(data)-tt.cut]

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
			if err != nil || l.Analyzer != "ubifs@2" {
				t.Fatalf("lists %+v, %v", l, err)
			}
			rs, err := st.Recipes(d.ID)
			if err != nil || len(rs) != 1 || rs[0].Op != "lzoblocks@2" {
				t.Fatalf("recipes %+v, %v", rs, err)
			}
			got := map[string][]byte{}
			for _, e := range rs[0].Meta.Entries {
				if e.Kind == "" {
					got[e.Path] = build(rs[0].Inputs[e.Input].Ref.ID)
				} else if !strings.HasSuffix(e.Path, "#ubifs-metadata") {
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
			for r := range slices.Chunk(runs, 32) {
				if bytes.Equal(r[24:28], zeros(4)) {
					copied++
				} else {
					packed++
				}
			}
			if packed != tt.packed || copied != tt.copied {
				t.Errorf("%d blocks compressed and %d copied, want %d and %d", packed, copied, tt.packed, tt.copied)
			}
		})
	}
}
