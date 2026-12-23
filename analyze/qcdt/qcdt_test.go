package qcdt_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// dtb is a device tree's header and noise, size bytes in all.
func dtb(seed byte, size int) []byte {
	b := make([]byte, size)
	rand.NewChaCha8([32]byte{seed}).Read(b)
	binary.BigEndian.PutUint32(b, 0xd00dfeed)
	binary.BigEndian.PutUint32(b[4:], uint32(size))
	return b
}

type board struct {
	ids   []uint32
	tree  int
	model string
}

// table is boards' entries, then trees, each padded to a page as its size says.
func table(version uint32, boards []board, trees ...[]byte) []byte {
	const page = 2048
	le := binary.LittleEndian
	ids := map[byte]int{1: 3, 2: 4, 3: 8}[byte(version)]
	model := version>>8 != 0
	n := 4*ids + 8
	if model {
		n += 32
	}
	up := func(n int) int { return (n + page - 1) / page * page }
	at, sizes := make([]int, len(trees)), make([]int, len(trees))
	end := up(12 + n*len(boards) + 4)
	for i, t := range trees {
		at[i], sizes[i] = end, up(len(t))
		end += sizes[i]
	}
	b := le.AppendUint32([]byte("QCDT"), version)
	b = le.AppendUint32(b, uint32(len(boards)))
	for _, bd := range boards {
		e := make([]byte, n)
		for i, v := range bd.ids {
			le.PutUint32(e[4*i:], v)
		}
		le.PutUint32(e[4*ids:], uint32(at[bd.tree]))
		le.PutUint32(e[4*ids+4:], uint32(sizes[bd.tree]))
		if model {
			copy(e[4*ids+8:], bd.model)
		}
		b = append(b, e...)
	}
	b = append(b, make([]byte, end-len(b))...)
	for i, t := range trees {
		copy(b[at[i]:], t)
	}
	return b
}

func TestTable(t *testing.T) {
	x, y := dtb(1, 9001), dtb(2, 5000)
	boards := []board{{[]uint32{0x122, 1, 0, 0x10000}, 0, ""}, {[]uint32{0x122, 1, 0, 0x20000}, 0, ""}, {[]uint32{0x122, 0x15, 2, 0x10000}, 1, ""}}
	three := table(3, boards, x, y)
	mod := func(b []byte, f func([]byte)) []byte { b = bytes.Clone(b); f(b); return b }
	le := binary.LittleEndian
	for _, tt := range []struct {
		name  string
		data  []byte
		names []string // in the order they lie; nil: not decomposed
		trees [][]byte
	}{
		{"v3, two boards sharing a tree", three, []string{"122-1-0.dtb", "122-15-2.dtb"}, [][]byte{x, y}},
		{"v2", table(2, boards, x, y), []string{"122-1-0.dtb", "122-15-2.dtb"}, [][]byte{x, y}},
		{"v1, no subtype", table(1, []board{{[]uint32{7, 8, 1}, 0, ""}, {[]uint32{7, 9, 1}, 1, ""}}, x, y), []string{"7-8.dtb", "7-9.dtb"}, [][]byte{x, y}},
		{"models", table(0x103, []board{{[]uint32{7, 8}, 1, "some/thing"}, {[]uint32{7, 8}, 0, "other"}}, x, y), []string{"other-7-8-0.dtb", "some_thing-7-8-0.dtb"}, [][]byte{x, y}},
		{"boards that differ by revision, a tree each", table(3, []board{{[]uint32{7, 8, 0, 1}, 0, ""}, {[]uint32{7, 8, 0, 2}, 1, ""}}, x, y), []string{"7-8-0.dtb", "7-8-0@3000.dtb"}, [][]byte{x, y}},
		{"the same tree twice", table(3, []board{{[]uint32{7, 8}, 0, ""}, {[]uint32{7, 9}, 1, ""}}, x, x), []string{"7-8-0.dtb", "7-9-0.dtb"}, [][]byte{x, x}},
		{"the rest of a partition after it", append(bytes.Clone(three), append(make([]byte, 1<<20), 1, 2, 3)...), []string{"122-1-0.dtb", "122-15-2.dtb"}, [][]byte{x, y}},
		{"the last page cut short", three[:len(three)-100], []string{"122-1-0.dtb", "122-15-2.dtb"}, [][]byte{x, y}},
		{"the last tree cut short", three[:len(three)-2000], nil, nil},
		{"no such version", mod(three, func(b []byte) { b[4] = 4 }), nil, nil},
		{"more entries than bytes", mod(three, func(b []byte) { le.PutUint32(b[8:], 16000) }), nil, nil},
		{"an entry within the table", mod(three, func(b []byte) { le.PutUint32(b[12+32:], 16) }), nil, nil},
		{"trees that overlap", mod(three, func(b []byte) { binary.BigEndian.PutUint32(b[2048+4:], 10300) }), nil, nil},
		{"no tree where one should be", mod(three, func(b []byte) { b[2048] = 0 }), nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := reassemble.New(memstore.New(), builtin.Registry(), reassemble.WithLog(t.Logf))
			defer a.Close()
			ctx := context.Background()
			d, err := a.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "dt"})
			if err != nil {
				t.Fatal(err)
			}
			rs, err := a.Store().Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			var trees [][]byte
			for _, r := range rs {
				if r.Meta.Analyzer != "qcdt@1" {
					t.Errorf("decomposed by %s", r.Meta.Analyzer)
				}
				for _, e := range r.Meta.Entries {
					var b bytes.Buffer
					if err := a.Build(ctx, r.Inputs[e.Input].Ref.ID, &b); err != nil {
						t.Fatal(err)
					}
					names, trees = append(names, e.Path), append(trees, b.Bytes())
				}
			}
			if !slices.Equal(names, tt.names) || !slices.EqualFunc(trees, tt.trees, bytes.Equal) {
				t.Errorf("trees %q, want %q, each its own bytes", names, tt.names)
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Fatalf("rebuild: %v", err)
			}
		})
	}
}
