package reassemble

import "testing"

// TestClaimParts claims a part known to be right by its way, planned again with something under it.
func TestClaimParts(t *testing.T) {
	recipe := &Recipe{Schema: SchemaVersion, Op: "x@1", Params: []byte("{}"), Inputs: []InputSpec{RefTo(Hash{2}, 100)}}
	part := func(under *node) *node {
		return &node{hash: Hash{1}, size: 100, recipe: recipe, rid: &recipeID{}, inputs: []*node{under}}
	}
	blob := func(h byte) *node { return &node{hash: Hash{h}, size: 100, blob: true} }
	for _, tt := range []struct {
		name  string
		under *node
		known bool
	}{
		{"as it was", blob(2), true},
		{"another blob", blob(3), false},
		{"provisional", &node{hash: Hash{2}, size: 100, blob: true, provisional: true}, false},
		{"held by an ingest", &node{hash: Hash{2}, size: 100, holding: &holding{}}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := &Archive{archive: &archive{}}
			w, err := wayOf(part(blob(2)), map[*node]way{})
			if err != nil {
				t.Fatal(err)
			}
			a.checked.claim(w.id)
			a.checked.settle(w.id, true)
			n := part(tt.under)
			if w, err = wayOf(n, map[*node]way{}); err != nil {
				t.Fatal(err)
			}
			p := &builtPart{n: n, way: w.id, keyed: !w.held, sure: w.sure, whole: true}
			if got := a.claimParts(&node{size: 100}, []*builtPart{p})[p]; got != tt.known {
				t.Errorf("known: %v, want %v", got, tt.known)
			}
		})
	}
}
