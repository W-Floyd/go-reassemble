package reassemble

import (
	"encoding/json"
	"testing"
)

// laidOp lays out its inputs as its params say.
type laidOp struct{ Op }

func (laidOp) Layout(params json.RawMessage, _ []Input, _ int64) (out []Segment, err error) {
	var segs [][3]int64
	err = json.Unmarshal(params, &segs)
	for _, s := range segs {
		out = append(out, Segment{s[0], s[1], s[2]})
	}
	return out, err
}

type madeOp struct{ Op }

func TestPlacesIn(t *testing.T) {
	of := func(size int64, op Op, params string, in ...*node) *node {
		r := &Recipe{Params: json.RawMessage(params)}
		for _, k := range in {
			r.Inputs = append(r.Inputs, RefTo(Hash{}, k.size))
		}
		return &node{size: size, op: op, recipe: r, inputs: in}
	}
	blob := func(size int64) *node { return &node{size: size, blob: true} }
	for _, tt := range []struct {
		name string
		top  func(a, b *node) *node
		a, b span
	}{
		{"side by side", func(a, b *node) *node {
			return of(210, laidOp{}, `[[0,0,100],[-1,0,10],[1,0,100]]`, a, b)
		}, span{0, 100}, span{110, 210}},
		{"each compressed to half", func(a, b *node) *node {
			return of(100, laidOp{}, `[[0,0,50],[1,0,50]]`, of(50, madeOp{}, `{}`, a), of(50, madeOp{}, `{}`, b))
		}, span{0, 50}, span{50, 100}},
		{"parts of one input", func(a, b *node) *node {
			both := of(200, laidOp{}, `[[0,0,100],[1,0,100]]`, a, b)
			return of(150, laidOp{}, `[[0,50,150]]`, both)
		}, span{0, 50}, span{50, 150}},
		{"one compressed from several", func(a, b *node) *node {
			return of(50, madeOp{}, `{}`, a, b)
		}, span{0, 25}, span{25, 50}},
		{"twice, far apart", func(a, b *node) *node {
			return of(1000, laidOp{}, `[[0,0,40],[1,0,100],[2,0,760],[0,0,100]]`, a, b, blob(760))
		}, span{900, 1000}, span{40, 140}},
		{"one of the other", func(a, b *node) *node {
			a.op, a.inputs = laidOp{}, []*node{b}
			a.recipe = &Recipe{Params: json.RawMessage(`[[-1,0,50],[0,0,50]]`), Inputs: []InputSpec{RefTo(Hash{}, 100)}}
			return of(100, laidOp{}, `[[0,0,100]]`, a)
		}, span{0, 100}, span{50, 100}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, b := blob(100), blob(100)
			got := placesIn(tt.top(a, b), []*node{a, b})
			if got[a] != tt.a || got[b] != tt.b {
				t.Errorf("%v and %v, want %v and %v", got[a], got[b], tt.a, tt.b)
			}
		})
	}
}
