package gpt_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/internal/fattest"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func noise(seed byte, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{seed}).Read(b)
	return b
}

// part is a partition of sectors from and to, or of what data fills.
type part struct {
	name     string
	from, to int
	data     []byte
}

// protective is the MBR of a disk with a GPT, or of one with a partition of type typ.
func protective(typ byte) []byte {
	b := make([]byte, 512)
	b[446+4], b[446+8], b[446+12] = typ, 40, 8
	b[510], b[511] = 0x55, 0xaa
	return b
}

// disk has both tables, of 128 entries.
func disk(sector, sectors int, parts ...part) []byte {
	le := binary.LittleEndian
	b := make([]byte, sector*sectors)
	copy(b, protective(0xee))
	entries := make([]byte, 128*128)
	for i, p := range parts {
		if p.to == 0 {
			p.to = p.from + len(p.data)/sector - 1
		}
		e := entries[128*i:]
		e[0], e[16] = 0xaa, byte(i+1)
		le.PutUint64(e[32:], uint64(p.from))
		le.PutUint64(e[40:], uint64(p.to))
		for j, u := range utf16.Encode([]rune(p.name)) {
			le.PutUint16(e[56+2*j:], u)
		}
		if at := p.from * sector; at < len(b) {
			copy(b[at:], p.data)
		}
	}
	n := len(entries) / sector
	for _, t := range [][2]int{{1, 2}, {sectors - 1, sectors - 1 - n}} {
		copy(b[t[1]*sector:], entries)
		h := b[t[0]*sector:][:92]
		copy(h, "EFI PART")
		le.PutUint32(h[12:], 92)
		le.PutUint64(h[24:], uint64(t[0]))
		le.PutUint64(h[72:], uint64(t[1]))
		le.PutUint32(h[80:], 128)
		le.PutUint32(h[84:], 128)
		le.PutUint32(h[88:], crc32.ChecksumIEEE(entries))
		le.PutUint32(h[16:], crc32.ChecksumIEEE(h))
	}
	return b
}

// with is b with data at at.
func with(b []byte, at int, data []byte) []byte {
	b = bytes.Clone(b)
	copy(b[at:], data)
	return b
}

func TestPartitions(t *testing.T) {
	fat := fattest.Image{Cluster: 1, Files: []fattest.File{{Name: "a", Data: noise(1, 3000)}}}.Bytes()
	f := len(fat) / 512
	a, b := noise(2, 8*512), noise(3, 8*512)
	boot := noise(5, 70<<10)
	two := disk(512, 200, part{name: "a", from: 40, data: a}, part{name: "b", from: 60, data: b})
	isTwo := []file{{"p1-a.img", a}, {"p2-b.img", b}}
	const unpartitioned = "sector-40.img"
	for _, tt := range []struct {
		name string
		data []byte
		want []file
		err  string // logged; none if it is left without
	}{
		{"a volume, and a name used twice", disk(512, 200+f, part{name: "x", from: 40, data: fat}, part{name: "x", from: 60 + f, data: a}), []file{{"p1-x.img", fat}, {"p2-x.img", a}}, ""},
		{"4096-byte sectors", disk(4096, 50, part{name: "a", from: 10, data: a}), []file{{"p1-a.img", a}}, ""},
		{"in another order", disk(512, 200, part{name: "a", from: 60, data: a}, part{name: "b", from: 40, data: b}), []file{{"p2-b.img", b}, {"p1-a.img", a}}, ""},
		{"right after the table", disk(512, 200, part{name: "a", from: 34, data: a}), []file{{"p1-a.img", a}}, ""},
		{"a name that is none", disk(512, 200, part{from: 40, data: a}), []file{{"p1.img", a}}, ""},
		{"a name that is a path", disk(512, 200, part{name: "../../\\é\n:b", from: 40, data: a}), []file{{"p1-.._..__é__b.img", a}}, ""},
		{"what is in no partition", disk(512, 400, part{name: "a", from: 200, data: a}, part{name: "b", from: 34, to: 33}), []file{{"p1-a.img", a}}, ""},
		{"much in no partition", with(disk(512, 400, part{name: "a", from: 200, data: a}), 40*512, boot), []file{{unpartitioned, boot}, {"p1-a.img", a}}, ""},
		{"the primary damaged", with(two, 600, []byte{1}), isTwo, ""},
		{"no MBR", with(two, 0, make([]byte, 512)), isTwo, ""},
		{"cut short in the last", two[:64*512], []file{{"p1-a.img", a}, {"p2-b.img", b[:4*512]}}, ""},
		{"cut short before the last", two[:50*512], isTwo[:1], ""},

		{"the table alone", two[:34*512], nil, ""},
		{"no partitions", disk(512, 200), nil, ""},
		{"partitions in the MBR too", with(two, 0, protective(0x0c)), nil, ""},
		{"both damaged", with(with(two, 600, []byte{1}), 199*512+80, []byte{1}), nil, "checksum is wrong"},
		{"over each other", disk(512, 200, part{name: "a", from: 40, data: a}, part{name: "b", from: 47, data: b}), nil, "is over partition"},
		{"over the table", disk(512, 200, part{name: "a", from: 1, to: 199}), nil, "is of sectors 1 to 199"},
		{"no GPT", with(make([]byte, 100*512), 0, protective(0xee)), nil, "no partition table"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var logged []string
			st := memstore.New()
			ar := reassemble.New(st, builtin.Registry(), reassemble.WithLog(func(f string, args ...any) {
				mu.Lock()
				defer mu.Unlock()
				logged = append(logged, fmt.Sprintf(f, args...))
			}))
			defer ar.Close()
			ctx := context.Background()
			d, err := ar.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "x"})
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
			if !bytes.Equal(build(d.ID), tt.data) {
				t.Error("rebuilt otherwise")
			}
			rs, err := st.Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			by := func(r *reassemble.Recipe) bool { return r.Meta.Analyzer == "gpt@1" }
			if tt.want == nil {
				said := slices.IndexFunc(logged, func(s string) bool { return strings.Contains(s, " gpt@1") })
				if slices.ContainsFunc(rs, by) || (said >= 0) != (tt.err != "") || said >= 0 && !strings.Contains(logged[said], tt.err) {
					t.Errorf("recipes %+v, logged %.600q, want %q", rs, logged, tt.err)
				}
				return
			}
			if len(rs) != 1 || !by(rs[0]) {
				t.Fatalf("recipes %+v, logged %.600q", rs, logged)
			}
			optest.RandomRanges(t, ar, d.ID, tt.data, 1, 32)
			if len(rs[0].Meta.Entries) != len(tt.want) {
				t.Fatalf("lists %+v", rs[0].Meta.Entries)
			}
			for i, e := range rs[0].Meta.Entries {
				in := rs[0].Inputs[e.Input].Ref
				if e.Path != tt.want[i].path || !bytes.Equal(build(in.ID), tt.want[i].data) {
					t.Errorf("entry %d is %q, of %d bytes, want %q, of %d, or not its bytes", i, e.Path, in.Size, tt.want[i].path, len(tt.want[i].data))
				}
				if (e.Kind == "gpt-unpartitioned") != (e.Path == unpartitioned) {
					t.Errorf("%s is of kind %q", e.Path, e.Kind)
				}
				if inner, err := st.Recipes(in.ID); err != nil || in.Size == int64(len(fat)) && len(inner) != 1 {
					t.Errorf("%s has recipes %+v, %v", e.Path, inner, err)
				}
			}
		})
	}
}

type file struct {
	path string
	data []byte
}
