package chunkwin

import (
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/W-Floyd/go-reassemble/internal/anchors"
)

// Each chunk's window holds the base bytes the chunk came from, wherever they went, within
// the base and the limit, at a margin of a chunk or a sixteenth of one.
func TestPlace(t *testing.T) {
	const c = 4 << 20
	base := make([]byte, 24<<20)
	r := rand.New(rand.NewPCG(5, 6))
	for i := range base {
		base[i] = byte(r.Uint32())
	}
	other := make([]byte, 16<<20)
	for i := range other {
		other[i] = byte(r.Uint32())
	}
	type row struct {
		name   string
		from   [][2]int // the target: base ranges, in order; nil: other
		margin int
	}
	var rows []row
	for _, r := range []row{
		{"the same", [][2]int{{0, 24 << 20}}, 0},
		{"a block moved far", [][2]int{{0, c}, {4 * c, 5 * c}, {c, 4 * c}, {5 * c, 6 * c}}, 0},
		{"shifted by a little", [][2]int{{0, c / 3}, {c / 2, 6 * c}}, 0},
		{"repeated", [][2]int{{0, 2 * c}, {0, 2 * c}, {0, 2 * c}}, 0},
		{"half of it", [][2]int{{3 * c, 6 * c}}, 0},
		{"nothing shared", nil, 0},
	} {
		for _, m := range []int{c, c / 16} {
			r.margin = m
			rows = append(rows, r)
		}
	}
	for _, tt := range rows {
		t.Run(fmt.Sprintf("%s, margin %d KiB", tt.name, tt.margin>>10), func(t *testing.T) {
			target := other
			if tt.from != nil {
				target = nil
				for _, f := range tt.from {
					target = append(target, base[f[0]:f[1]]...)
				}
			}
			bo, bk := anchors.Points(base)
			to, tk := anchors.Points(target)
			wins := Place(bo, bk, to, tk, len(base), len(target), c, tt.margin, 4*c)
			if len(wins) != (len(target)+c-1)/c {
				t.Fatalf("%d windows for %d bytes", len(wins), len(target))
			}
			for i, w := range wins {
				total := 0
				for j, rg := range w {
					if rg[0] < 0 || rg[1] > len(base) || rg[0] >= rg[1] || j > 0 && rg[0] <= w[j-1][1] {
						t.Fatalf("chunk %d: window %v", i, w)
					}
					total += rg[1] - rg[0]
				}
				if total > 4*c {
					t.Errorf("chunk %d: window of %d bytes", i, total)
				}
				// The chunk's bytes, as base ranges, but a margin at either edge: the first
				// and last anchor of a chunk are some KiB in.
				at := 0
				for _, f := range tt.from {
					lo, hi := max(i*c, at)+Pad, min((i+1)*c, at+f[1]-f[0])-Pad
					if lo < hi && !inWindow(w, f[0]+lo-at, f[0]+hi-at) {
						t.Errorf("chunk %d: base [%d, %d) not in its window %v", i, f[0]+lo-at, f[0]+hi-at, w)
					}
					at += f[1] - f[0]
				}
			}
		})
	}
}

// inWindow is whether [lo, hi) lies in w's ranges.
func inWindow(w [][2]int, lo, hi int) bool {
	for _, r := range w {
		if lo >= r[0] && lo < r[1] {
			if hi <= r[1] {
				return true
			}
			lo = r[1]
		}
	}
	return false
}
