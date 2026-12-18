package reassemble

import (
	"context"
	"encoding/json"
	"io"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/W-Floyd/go-reassemble/internal/anchors"
)

// Each chunk's window holds the base bytes the chunk came from, wherever they went, within
// the base and windowMax chunks.
func TestPlaceWindows(t *testing.T) {
	const c = deltaChunk
	base := make([]byte, 24<<20)
	r := rand.New(rand.NewPCG(5, 6))
	for i := range base {
		base[i] = byte(r.Uint32())
	}
	other := make([]byte, 16<<20)
	for i := range other {
		other[i] = byte(r.Uint32())
	}
	for _, tt := range []struct {
		name string
		from [][2]int // the target: base ranges, in order; nil: other
	}{
		{"the same", [][2]int{{0, 24 << 20}}},
		{"a block moved far", [][2]int{{0, c}, {4 * c, 5 * c}, {c, 4 * c}, {5 * c, 6 * c}}},
		{"shifted by a little", [][2]int{{0, c / 3}, {c / 2, 6 * c}}},
		{"repeated", [][2]int{{0, 2 * c}, {0, 2 * c}, {0, 2 * c}}},
		{"half of it", [][2]int{{3 * c, 6 * c}}},
		{"nothing shared", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target := other
			if tt.from != nil {
				target = nil
				for _, f := range tt.from {
					target = append(target, base[f[0]:f[1]]...)
				}
			}
			bo, bk := anchors.Points(base)
			to, tk := anchors.Points(target)
			wins := placeWindows(bo, bk, to, tk, len(base), len(target))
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
				if total > windowMax*c {
					t.Errorf("chunk %d: window of %d bytes", i, total)
				}
				// The chunk's bytes, as base ranges, but a margin at either edge: the first
				// and last anchor of a chunk are some KiB in.
				at := 0
				for _, f := range tt.from {
					lo, hi := max(i*c, at)+windowPad, min((i+1)*c, at+f[1]-f[0])-windowPad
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

// A delta's depth counts its base's, through deltas whole and chunked, whatever form a
// chunk takes: a delta of a window, a window itself, or a delta of the base whole.
func TestDeltaDepth(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterOp(depthDeltaOp{})
	reg.RegisterOp(depthSpliceOp{})
	delta, splice := depthDeltaOp{}.ID().String(), spliceOp.String()
	ref := func(b byte) InputSpec { return RefTo(Hash{b}, 1) }
	rec := func(target byte, op, meta string, inputs ...InputSpec) *Recipe {
		return &Recipe{Target: TargetOf(Digests{Hash{target}, 1}), Op: op, Inputs: inputs, Meta: &Meta{Analyzer: meta}}
	}
	const blob, b1, tg, w, c, p = 1, 2, 4, 5, 6, 7
	b1Delta := rec(b1, delta, metaDelta, ref(blob), ref(p)) // b1 a delta of blob
	for _, tt := range []struct {
		name string
		recs []*Recipe
		want int
	}{
		{"a blob", nil, 0},
		{"a whole delta of a delta", []*Recipe{b1Delta, rec(tg, delta, metaDelta, ref(b1), ref(p))}, 2},
		{"chunks, a delta of a window", []*Recipe{b1Delta, rec(w, splice, metaWindow, ref(b1)), rec(c, delta, metaChunk, ref(w), ref(p)), rec(tg, splice, metaChunks, ref(c), ref(c))}, 2},
		{"chunks, a window itself", []*Recipe{b1Delta, rec(w, splice, metaWindow, ref(b1)), rec(tg, splice, metaChunks, ref(w))}, 2},
		{"chunks, a delta of the base whole", []*Recipe{b1Delta, rec(c, delta, metaChunk, ref(b1), ref(p)), rec(tg, splice, metaChunks, ref(c))}, 2},
		{"chunks of a blob", []*Recipe{rec(w, splice, metaWindow, ref(blob)), rec(c, delta, metaChunk, ref(w), ref(p)), rec(tg, splice, metaChunks, ref(c))}, 1},
		{"a splice of no delta", []*Recipe{rec(tg, splice, "", ref(blob))}, 0},
	} {
		st := depthStore{recipes: map[Hash][]*Recipe{}}
		for _, r := range tt.recs {
			st.recipes[r.Target.ID] = append(st.recipes[r.Target.ID], r)
		}
		a := &Archive{store: st, reg: reg}
		if got := a.deltaDepth(Hash{tg}); got != tt.want {
			t.Errorf("%s: depth %d, want %d", tt.name, got, tt.want)
		}
	}
}

// depthStore serves recipes, and their parents; deltaDepth and chunkable ask nothing else.
type depthStore struct {
	Store
	recipes map[Hash][]*Recipe
}

func (s depthStore) Recipes(h Hash) ([]*Recipe, error) { return s.recipes[h], nil }

func (s depthStore) Parents(h Hash) ([]Hash, error) {
	var out []Hash
	for t, rs := range s.recipes {
		for _, r := range rs {
			if slices.ContainsFunc(r.Inputs, func(in InputSpec) bool { return in.Ref != nil && in.Ref.ID == h }) {
				out = append(out, t)
			}
		}
	}
	return out, nil
}

// A target is diffed in chunks from the chunk size, or smaller if it is already a window's
// base; only against a base whose ranges read without building it whole; never with chunks
// off.
func TestChunkable(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterOp(depthDeltaOp{})
	reg.RegisterOp(depthSpliceOp{})
	blob := &node{hash: Hash{1}, size: 1 << 30, blob: true}
	splice := &node{hash: Hash{2}, size: 1 << 30, recipe: &Recipe{}, op: depthSpliceOp{}, inputs: []*node{blob, nil}}
	whole := &node{hash: Hash{3}, size: 1 << 30, recipe: &Recipe{}, op: depthDeltaOp{}, inputs: []*node{blob, blob}}
	overWhole := &node{hash: Hash{4}, size: 1 << 30, recipe: &Recipe{}, op: depthSpliceOp{}, inputs: []*node{whole}}
	const min = 64 << 20
	target, small, windowed := Hash{10}, Hash{11}, Hash{12}
	st := depthStore{recipes: map[Hash][]*Recipe{
		{20}: {{Target: TargetOf(Digests{Hash{20}, 1}), Op: spliceOp.String(), Inputs: []InputSpec{RefTo(windowed, min/2)}, Meta: &Meta{Analyzer: metaWindow}}},
		{21}: {{Target: TargetOf(Digests{Hash{21}, 1}), Op: spliceOp.String(), Inputs: []InputSpec{RefTo(small, min/2)}}},
	}}
	for _, tt := range []struct {
		name     string
		chunkMin int64
		d        Digests
		base     *node
		want     bool
	}{
		{"large, a blob base", min, Digests{target, min}, blob, true},
		{"large, a ranged base", min, Digests{target, min}, splice, true},
		{"large, a whole delta base", min, Digests{target, min}, whole, false},
		{"large, ranged over a whole delta", min, Digests{target, min}, overWhole, false},
		{"small", min, Digests{small, min / 2}, blob, false},
		{"small, a window's base", min, Digests{windowed, min / 2}, blob, true},
		{"a window's base, one chunk", min, Digests{windowed, deltaChunk}, blob, false},
		{"chunks off", 0, Digests{target, min}, blob, false},
	} {
		a := &Archive{store: st, reg: reg, chunkMin: tt.chunkMin}
		if got := a.chunkable(tt.d, tt.base); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

// depthDeltaOp is a DeltaOp, not Ranged.
type depthDeltaOp struct{}

func (depthDeltaOp) ID() OpID                                    { return OpID{Name: "depthdelta", Version: 1} }
func (depthDeltaOp) Estimate() Speed                             { return Speed{} }
func (depthDeltaOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (depthDeltaOp) Build(context.Context, Env, json.RawMessage, []Input, int64, io.Writer) error {
	return nil
}
func (depthDeltaOp) DecodeMemory(base, t int64) int64 { return 0 }
func (depthDeltaOp) HoldsBase() bool                  { return true }

type depthSpliceOp struct{}

func (depthSpliceOp) ID() OpID                                    { return spliceOp }
func (depthSpliceOp) Estimate() Speed                             { return Speed{} }
func (depthSpliceOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (depthSpliceOp) Build(context.Context, Env, json.RawMessage, []Input, int64, io.Writer) error {
	return nil
}
func (depthSpliceOp) BuildRange(context.Context, Env, json.RawMessage, []Input, int64, int64, int64, io.Writer) error {
	return nil
}
