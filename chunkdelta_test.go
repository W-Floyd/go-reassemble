package reassemble

import (
	"context"
	"encoding/json"
	"io"
	"slices"
	"testing"
	"time"
)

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
		a := &Archive{store: st, archive: &archive{reg: reg}}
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
	// A chunked delta: a splice of chunks, each a delta of its window, a splice of the base.
	chunkOf := func(base *node) *node {
		win := &node{hash: Hash{5}, size: deltaChunk, recipe: &Recipe{Meta: &Meta{Analyzer: metaWindow}}, op: depthSpliceOp{}, inputs: []*node{base}}
		c := &node{hash: Hash{6}, size: deltaChunk, recipe: &Recipe{Meta: &Meta{Analyzer: metaChunk}}, op: depthDeltaOp{}, inputs: []*node{win, blob}}
		return &node{hash: Hash{7}, size: 1 << 30, recipe: &Recipe{Meta: &Meta{Analyzer: metaChunks}}, op: depthSpliceOp{}, inputs: []*node{c, c}}
	}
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
		{"large, a chunked delta base", min, Digests{target, min}, chunkOf(blob), true},
		{"large, a chunked delta of a whole delta", min, Digests{target, min}, chunkOf(whole), false},
		{"small", min, Digests{small, min / 2}, blob, false},
		{"small, a window's base", min, Digests{windowed, min / 2}, blob, true},
		{"a window's base, one chunk", min, Digests{windowed, deltaChunk}, blob, false},
		{"chunks off", 0, Digests{target, min}, blob, false},
	} {
		a := &Archive{store: st, archive: &archive{reg: reg}}
		if got := a.chunkable(packSettings{chunkMin: tt.chunkMin}, tt.d, tt.base); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

// Walks of a plan see each node once: a chunked delta names its base once a chunk, so that
// walking a chain of them by its edges takes chunks^depth steps.
func TestWalkChunkedChain(t *testing.T) {
	const chunks = 500
	reg := NewRegistry()
	reg.RegisterOp(depthDeltaOp{})
	reg.RegisterOp(depthSpliceOp{})
	a := &Archive{store: depthStore{}, archive: &archive{reg: reg}}
	delta, splice := depthDeltaOp{}.ID().String(), spliceOp.String()
	held := func(id byte) *node { return &node{hash: Hash{id}, size: 1, held: io.NewSectionReader(nil, 0, 1)} }
	n := held(1)
	for d := range maxDeltaChain {
		top := &node{hash: Hash{2, byte(d)}, size: 1 << 30, recipe: &Recipe{Op: splice, Meta: &Meta{Analyzer: metaChunks}}, op: depthSpliceOp{}}
		for i := range chunks {
			at := [2]byte{byte(i), byte(i >> 8)}
			win := &node{hash: Hash{3, byte(d), at[0], at[1]}, size: deltaChunk, recipe: &Recipe{Op: splice, Meta: &Meta{Analyzer: metaWindow}}, op: depthSpliceOp{}, inputs: []*node{n}}
			top.inputs = append(top.inputs, &node{hash: Hash{4, byte(d), at[0], at[1]}, size: deltaChunk, recipe: &Recipe{Op: delta, Meta: &Meta{Analyzer: metaChunk}}, op: depthDeltaOp{}, inputs: []*node{win, held(5)}})
		}
		n = top
	}
	for name, walk := range map[string]func() bool{
		"rangeCheap":  func() bool { return rangeCheap(n) },
		"buildMemory": func() bool { return a.buildMemory(n) == maxDeltaChain*deltaChunk }, // a window held at each depth
		"trashRotten": func() bool { return a.trashRotten(context.Background(), n) == nil },
	} {
		t.Run(name, func(t *testing.T) {
			done := make(chan bool, 1)
			go func() { done <- walk() }()
			select {
			case ok := <-done:
				if !ok {
					t.Error("wrong answer")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("still walking")
			}
		})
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
func (depthDeltaOp) HoldsBase(bool) bool              { return true }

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
