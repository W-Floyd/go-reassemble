package mbr_test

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

// at is what a disk has from a sector on.
type at struct {
	sector int
	data   []byte
}

func disk(sectors int, has ...at) []byte {
	b := make([]byte, sectors*512)
	for _, h := range has {
		if h.sector >= sectors {
			continue
		}
		copy(b[h.sector*512:], h.data)
	}
	return b
}

func TestPartitions(t *testing.T) {
	fat := fattest.Image{Cluster: 1, Files: []fattest.File{{Name: "a", Data: noise(1, 3000)}}}.Bytes()
	f := uint32(len(fat) / 512)
	a, b, c := noise(2, 8*512), noise(3, 8*512), noise(4, 8*512)
	boot := noise(5, 70<<10)
	type file struct {
		path string
		data []byte
	}
	const unpartitioned = "sector-16.img"
	// Two logical partitions in an extended one from sector 100.
	logical := func(first, second []byte) []at {
		return []at{{0, table(entry{0x83, 10, 8}, entry{}, entry{0x0f, 100, 200})}, {10, a}, {100, first}, {110, b}, {150, second}, {160, c}}
	}
	first, second := table(entry{0x83, 10, 8}, entry{5, 50, 20}), table(entry{0x83, 10, 8})
	for _, tt := range []struct {
		name string
		data []byte
		want []file
		err  string // logged; none if it is not taken for a disk
	}{
		{"one", disk(40+int(f), at{0, table(entry{0xc, 20, f})}, at{20, fat}), []file{{"p1.img", fat}}, ""},
		{"in another order, and a slot unused", disk(100, at{0, table(entry{0x83, 60, 8}, entry{}, entry{0x83, 20, 8})}, at{60, a}, at{20, b}),
			[]file{{"p3.img", b}, {"p1.img", a}}, ""},
		{"logical", disk(400, logical(first, second)...), []file{{"p1.img", a}, {"p5.img", b}, {"p6.img", c}}, ""},
		{"a boot loader before them", disk(300, at{0, table(entry{0x83, 200, 8})}, at{16, boot}, at{200, a}), []file{{unpartitioned, boot}, {"p1.img", a}}, ""},
		{"something after them, not a sector", append(disk(30, at{0, table(entry{0x83, 20, 8})}, at{20, a}), 1, 2, 3), []file{{"p1.img", a}}, ""},
		{"cut short in the last", disk(64, at{0, table(entry{0x83, 20, 8}, entry{0x83, 60, 8})}, at{20, a}, at{60, b}), []file{{"p1.img", a}, {"p2.img", b[:4*512]}}, ""},
		{"cut short before the last", disk(50, at{0, table(entry{0x83, 20, 8}, entry{0x83, 60, 8})}, at{20, a}), []file{{"p1.img", a}}, ""},
		{"cut short before the logical ones", disk(50, logical(first, second)...), []file{{"p1.img", a}}, ""},
		{"a logical table lost", disk(400, logical(first, noise(6, 512))...), []file{{"p1.img", a}, {"p5.img", b}}, ""},
		{"logical tables in a loop", disk(400, logical(first, table(entry{0x83, 10, 8}, entry{5, 0, 20}))...), []file{{"p1.img", a}, {"p5.img", b}, {"p6.img", c}}, ""},
		{"the longest there can be", disk(40, at{0, table(entry{0x83, 20, 1<<32 - 1})}, at{20, a}), []file{{"p1.img", append(bytes.Clone(a), make([]byte, 12*512)...)}}, ""},

		{"logical ones and tables past the end", disk(400, logical(table(entry{0x83, 1<<32 - 90, 8}, entry{5, 1<<32 - 90, 8}), second)...), []file{{"p1.img", a}}, ""},
		{"logical ones over each other", disk(400, at{0, table(entry{5, 100, 200})}, at{100, table(entry{0x83, 10, 8}, entry{5, 5, 20})}, at{105, table(entry{0x83, 6, 8})}), nil, "partition 6 is over partition 5"},
		{"primaries over each other", disk(100, at{0, table(entry{0x83, 20, 8}, entry{0x83, 27, 8})}, at{20, a}), nil, ""},
		{"a GPT disk's", disk(100, at{0, table(entry{0xee, 1, 99})}, at{20, a}), nil, ""},
		{"one of no type", disk(100, at{0, table(entry{0, 20, 8}, entry{0x83, 60, 8})}, at{20, a}, at{60, b}), []file{{"p1.img", a}, {"p2.img", b}}, ""},
		{"all of no type", disk(100, at{0, table(entry{0, 20, 8})}, at{20, a}), nil, ""},
		{"no partitions", disk(100, at{0, table()}, at{20, a}), nil, ""},
		{"all past the end", disk(10, at{0, table(entry{0x83, 20, 8})}), nil, ""},
		{"over the table", disk(100, at{0, table(entry{0x83, 0, 8})}), nil, ""},
		{"a FAT volume", fat, nil, ""},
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
			by := func(r *reassemble.Recipe) bool { return r.Meta.Analyzer == "mbr@1" }
			if tt.want == nil {
				said := slices.IndexFunc(logged, func(s string) bool { return strings.Contains(s, " mbr@1") })
				if slices.ContainsFunc(rs, by) || (said >= 0) != (tt.err != "") || said >= 0 && !strings.Contains(logged[said], tt.err) {
					t.Errorf("recipes %+v, logged %.600q, want %q", rs, logged, tt.err)
				}
				return
			}
			if len(rs) != 1 || !by(rs[0]) {
				t.Fatalf("recipes %+v, logged %.600q", rs, logged)
			}
			optest.RandomRanges(t, ar, d.ID, tt.data, 1, 32)
			var got []string
			for i, e := range rs[0].Meta.Entries {
				got = append(got, e.Path)
				in := rs[0].Inputs[e.Input].Ref
				if i < len(tt.want) && !bytes.Equal(build(in.ID), tt.want[i].data) {
					t.Errorf("%s is %d bytes, want %d, or not its own", e.Path, in.Size, len(tt.want[i].data))
				}
				if (e.Kind == "mbr-unpartitioned") != (e.Path == unpartitioned) {
					t.Errorf("%s is of kind %q", e.Path, e.Kind)
				}
				if inner, err := st.Recipes(in.ID); err != nil || in.Size == int64(len(fat)) && len(inner) != 1 {
					t.Errorf("%s has recipes %+v, %v", e.Path, inner, err)
				}
			}
			var want []string
			for _, w := range tt.want {
				want = append(want, w.path)
			}
			if !slices.Equal(got, want) {
				t.Errorf("lists %q, want %q", got, want)
			}
		})
	}
}
