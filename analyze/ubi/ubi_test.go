package ubi_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"math/rand/v2"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// flash is the geometry of an image: its eraseblocks, and where their data is.
type flash struct{ peb, vid, data int }

var nand = flash{128 << 10, 2048, 4096}

const layout = 0x7fffefff

// leb is an eraseblock: of a volume, or if data is nil one with no more than its erase counter.
type leb struct {
	vol, lnum uint32
	seq       uint64
	static    bool
	copied    bool
	badCRC    bool // of a copied one's data
	pad       int
	data      []byte
	bare      bool // a bad block: not even an erase counter
}

func sum(b []byte) uint32 { return ^crc32.ChecksumIEEE(b) }

func (f flash) image(ls ...leb) []byte {
	be := binary.BigEndian
	out := bytes.Repeat([]byte{0xff}, f.peb*len(ls))
	for i, l := range ls {
		if l.bare {
			continue
		}
		b := out[i*f.peb:][:f.peb]
		h := make([]byte, 64)
		copy(h, "UBI#\x01")
		be.PutUint64(h[8:], uint64(i%7)) // erase counter
		be.PutUint32(h[16:], uint32(f.vid))
		be.PutUint32(h[20:], uint32(f.data))
		be.PutUint32(h[24:], 0xcafe)
		be.PutUint32(h[60:], sum(h[:60]))
		copy(b, h)
		if l.data == nil {
			continue
		}
		h = make([]byte, 64)
		copy(h, "UBI!\x01\x01")
		if l.static {
			h[5] = 2
		}
		be.PutUint32(h[8:], l.vol)
		be.PutUint32(h[12:], l.lnum)
		if l.static || l.copied {
			be.PutUint32(h[20:], uint32(len(l.data)))
			be.PutUint32(h[32:], sum(l.data))
		}
		if l.copied {
			h[6] = 1
		}
		if l.badCRC {
			h[32] ^= 1
		}
		be.PutUint32(h[28:], uint32(l.pad))
		be.PutUint64(h[40:], l.seq)
		be.PutUint32(h[60:], sum(h[:60]))
		copy(b[f.vid:], h)
		copy(b[f.data:], l.data)
	}
	return out
}

type vol struct {
	reserved int
	name     string
}

// table is both copies of a volume table.
func table(vs ...vol) []leb {
	be := binary.BigEndian
	b := make([]byte, 172*128)
	for i := range 128 {
		r := b[i*172:][:172]
		if i < len(vs) && vs[i].reserved > 0 {
			be.PutUint32(r, uint32(vs[i].reserved))
			be.PutUint32(r[4:], 1)
			r[12] = 1
			be.PutUint16(r[14:], uint16(len(vs[i].name)))
			copy(r[16:], vs[i].name)
		}
		be.PutUint32(r[168:], sum(r[:168]))
	}
	return []leb{{vol: layout, data: b}, {vol: layout, lnum: 1, data: b}}
}

func noise(seed byte, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{seed}).Read(b)
	return b
}

func TestUBI(t *testing.T) {
	size := nand.peb - nand.data
	a, b, c := noise(1, size), noise(2, size), noise(3, size)
	ff := func(n int) []byte { return bytes.Repeat([]byte{0xff}, n) }
	of := func(vol, lnum uint32, seq uint64, data []byte) leb {
		return leb{vol: vol, lnum: lnum, seq: seq, data: data}
	}
	fixed := func(lnum uint32, data []byte) leb { return leb{lnum: lnum, static: true, data: data} }
	one := table(vol{9, "root"})
	img := func(t []leb, ls ...leb) []byte { return nand.image(append(slices.Clone(t), ls...)...) }
	whole := img(one, of(0, 0, 0, a), of(0, 1, 0, b))
	type want map[string][]byte
	twice := func(second leb) []byte { return img(one, of(0, 0, 5, a), of(0, 1, 5, b), second) }
	mangled := func(b []byte, off int) []byte { b = slices.Clone(b); b[off] ^= 1; return b }
	small := flash{64 << 10, 64, 128} // NOR
	odd := flash{3 * 512 << 10, 4096, 8192}
	for _, tt := range []struct {
		name string
		data []byte
		want want // nil if it is refused
	}{
		{"one volume", whole, want{"root": slices.Concat(a, b)}},
		{"two, and one empty", img(table(vol{5, "root"}, vol{1, "usr"}, vol{800, "cache"}), of(0, 0, 0, a), of(1, 0, 0, b), of(0, 1, 0, c)),
			want{"root": slices.Concat(a, c), "usr": b, "cache": nil}},
		{"in any order", img(one, of(0, 2, 3, c), of(0, 0, 9, a), of(0, 1, 1, b)), want{"root": slices.Concat(a, b, c)}},
		{"one never written", img(one, of(0, 0, 0, a), of(0, 3, 0, b)), want{"root": slices.Concat(a, ff(2*size), b)}},
		{"erased and bad blocks", nand.image(slices.Concat([]leb{{}, {bare: true}}, one, []leb{of(0, 0, 0, a), {}, {bare: true}, of(0, 1, 0, b), {}})...), want{"root": slices.Concat(a, b)}},
		{"written again", twice(of(0, 1, 6, c)), want{"root": slices.Concat(a, c)}},
		{"left from before", twice(of(0, 1, 4, c)), want{"root": slices.Concat(a, b)}},
		{"moved", twice(leb{lnum: 1, seq: 6, copied: true, data: c}), want{"root": slices.Concat(a, c)}},
		{"moved, interrupted", twice(leb{lnum: 1, seq: 6, copied: true, badCRC: true, data: c}), want{"root": slices.Concat(a, b)}},
		{"static", img(one, fixed(0, a), fixed(1, b[:777])), want{"root": slices.Concat(a, b[:777])}},
		{"static, one missing", img(one, fixed(0, a), fixed(2, b)), want{"root": slices.Concat(a, ff(size), b)}},
		{"static, empty", img(table(vol{1, "root"}, vol{1, "usr"}), fixed(0, []byte{}), of(1, 0, 0, a)), want{"root": nil, "usr": a}},
		{"aligned", img(one, leb{pad: 2048, data: a[:size-2048]}, leb{lnum: 1, pad: 2048, data: b[:size-2048]}), want{"root": slices.Concat(a[:size-2048], b[:size-2048])}},
		{"the table's first copy bad", mangled(whole, nand.data+20), want{"root": slices.Concat(a, b)}},
		{"a volume no longer in the table", img(one, of(0, 0, 0, a), of(7, 0, 0, b)), want{"root": a}},
		{"past what is reserved", img(one, of(0, 0, 0, a), of(0, 9, 0, b)), want{"root": a}},
		{"a name that is a path", img(table(vol{1, "../x"}), of(0, 0, 0, a)), want{"volume 0": a}},
		{"one volume's bytes another's", img(table(vol{1, "a"}, vol{1, "b"}), of(0, 0, 0, a), of(1, 0, 0, a)), want{"a": a, "b": a}},
		{"trailing bytes", append(slices.Clone(whole), 1, 2, 3), want{"root": slices.Concat(a, b)}},
		{"small headers", small.image(append(table(vol{2, "root"}), of(0, 0, 0, a[:small.peb-128]))...), want{"root": a[:small.peb-128]}},
		{"eraseblocks no power of two", odd.image(append(table(vol{2, "root"}), of(0, 0, 0, noise(4, odd.peb-odd.data)))...), want{"root": noise(4, odd.peb-odd.data)}},
		{"an image in a volume", img(one, of(0, 0, 0, small.image(leb{}, leb{})[:size])), want{"root": small.image(leb{}, leb{})[:size]}},
		{"cut short", whole[:len(whole)-1000], nil},
		{"no table", nand.image(of(0, 0, 0, a), of(0, 1, 0, b)), nil},
		{"both copies of the table bad", mangled(mangled(whole, nand.data+20), nand.peb+nand.data+20), nil},
		{"nothing written", img(one), nil},
		{"a bad first header", mangled(whole, 30), nil},
		{"many bytes declared", img(table(vol{1 << 30, "root"}), of(0, 1<<29, 0, a)), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			ar := reassemble.New(st, builtin.Registry(), reassemble.WithLog(t.Logf))
			defer ar.Close()
			ctx := context.Background()
			d, err := ar.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "flash.ubi"})
			if err != nil {
				t.Fatal(err)
			}
			l, err := st.MembersIn(ctx, d.ID, "")
			if tt.want == nil {
				if err == nil {
					t.Errorf("listed: %+v", l)
				}
			} else if err != nil || l.Analyzer != "ubi@1" || len(l.Entries) != len(tt.want) {
				t.Fatalf("lists %+v, %v", l, err)
			}
			for _, m := range l.Entries {
				want, ok := tt.want[m.Name]
				if !ok || m.Empty != (len(want) == 0) {
					t.Errorf("lists %+v", m)
				}
				if m.Empty {
					continue
				}
				var got bytes.Buffer
				if err := ar.Build(ctx, m.Member, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
					t.Errorf("%s is %d bytes, want %d as it holds (%v)", m.Name, got.Len(), len(want), err)
				}
			}
			var got bytes.Buffer
			if err := ar.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Errorf("rebuilt otherwise: %v", err)
			}
		})
	}
}
