package mbrpack_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"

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

// entry is a type, a start and a count of sectors.
type entry [3]uint32

func table(es ...entry) []byte {
	b := make([]byte, 512)
	for i, e := range es {
		p := b[446+16*i:]
		p[4] = byte(e[0])
		binary.LittleEndian.PutUint32(p[8:], e[1])
		binary.LittleEndian.PutUint32(p[12:], e[2])
	}
	b[510], b[511] = 0x55, 0xaa
	return b
}

// program is a PE of one section of n bytes.
func program(n int) []byte {
	le := binary.LittleEndian
	b := make([]byte, 128)
	copy(b, "MZ")
	b[60] = 64
	copy(b[64:], "PE\x00\x00\x64\x86\x01")
	copy(b[88:], ".text")
	le.PutUint32(b[88+16:], uint32(n))
	le.PutUint32(b[88+20:], 128)
	return append(b, noise(9, n)...)
}

func TestLayout(t *testing.T) {
	raw, other := noise(1, 20*512), noise(2, 8*512)
	fat := fattest.Image{Cluster: 1, Files: []fattest.File{{Name: "a", Data: noise(3, 3000)}}}.Bytes()
	ex := fattest.Image{ExFAT: true, Cluster: 1, Files: []fattest.File{{Name: "b", Data: noise(4, 3000)}}}.Bytes()
	exe := program(3000)
	sectors := func(b []byte) uint32 { return uint32(len(b) / 512) }
	head, tail := noise(5, 6<<10), noise(6, 32)
	gap := noise(7, 544)
	r, f, x, o := sectors(raw), sectors(fat), sectors(ex), sectors(other)
	primaries := table(entry{0, 1, r}, entry{0xb, 1 + r, x}, entry{0xb, 1 + r + x, x}, entry{5, 1 + r + 2*x, 1 << 20})
	one := table(entry{0xb, 1, r})
	// Two primary partitions of three, and two logical ones.
	full := func(last []byte) []byte {
		return slices.Concat(head, primaries, raw, gap, ex, gap,
			table(entry{6, 1, f}, entry{5, 1 + f, o + 1}), fat, gap, table(entry{6, 1, o}), last, gap, exe, tail)
	}
	type file struct {
		path string
		data []byte
	}
	for _, tt := range []struct {
		name string
		data []byte
		want []file
		err  string // logged; none if it is not taken for one
	}{
		{"one partition", slices.Concat(head, one, raw, gap, exe, tail), []file{{"p1.img", raw}, {"updater.exe", exe}}, ""},
		{"a partition not there, and logical ones", full(other), []file{{"p1.img", raw}, {"p2.img", ex}, {"p5.img", fat}, {"p6.img", other}, {"updater.exe", exe}}, ""},
		{"the last cut short", full(other[:3*512]), []file{{"p1.img", raw}, {"p2.img", ex}, {"p5.img", fat}, {"p6.img", other[:3*512]}, {"updater.exe", exe}}, ""},
		{"all primary ones there", slices.Concat(head, primaries, raw, gap, ex, gap, ex, gap, table(entry{6, 1, f}), fat, gap, exe, tail),
			[]file{{"p1.img", raw}, {"p2.img", ex}, {"p3.img", ex}, {"p5.img", fat}, {"updater.exe", exe}}, ""},

		{"no program", slices.Concat(head, one, raw, gap, noise(8, 4000), tail), nil, "no program"},
		{"a program that ends elsewhere", slices.Concat(head, one, raw, gap, exe, tail, tail), nil, "no program"},
		{"cut short", full(other)[:12000+len(raw)], nil, "ends before"},
		{"a logical partition's table lost", slices.Concat(head, primaries, raw, gap, ex, gap, ex, gap, other, exe, tail), nil, "no table of partition 5"},
		{"the longest partition there can be", slices.Concat(head, table(entry{0xb, 1, 1<<32 - 1}), raw, gap, exe, tail), nil, "no program"},
		{"a count of 0", slices.Concat(head, table(entry{0xb, 1, 0}), raw, gap, exe, tail), nil, ""},
		{"partitions apart", slices.Concat(head, table(entry{0xb, 1, r}, entry{0xb, 2 + r, r}), raw, gap, raw, gap, exe, tail), nil, ""},
		{"an extended one first", slices.Concat(head, table(entry{5, 1, r}), one, raw, gap, exe, tail), nil, ""},
		{"no partitions", slices.Concat(head, table(), raw, gap, exe, tail), nil, ""},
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
			by := func(r *reassemble.Recipe) bool { return r.Meta.Analyzer == "mbrpack@1" }
			if tt.want == nil {
				said := slices.IndexFunc(logged, func(s string) bool { return strings.Contains(s, "mbrpack@1") })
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
					t.Errorf("entry %d is %s, of %d bytes, want %s, of %d, or not its bytes", i, e.Path, in.Size, tt.want[i].path, len(tt.want[i].data))
				}
				inner, err := st.Recipes(in.ID)
				if err != nil {
					t.Fatal(err)
				}
				if volume := bytes.Equal(tt.want[i].data, fat) || bytes.Equal(tt.want[i].data, ex); volume != (len(inner) == 1) {
					t.Errorf("%s has recipes %+v", e.Path, inner)
				}
			}
		})
	}
}
