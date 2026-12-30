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
			w := wayOf(part(blob(2)), map[*node]way{})
			a.checked.claim(w.id)
			a.checked.settle(w.id, true)
			n := part(tt.under)
			w = wayOf(n, map[*node]way{})
			p := &builtPart{n: n, way: w.id, keyed: !w.held, sure: w.sure, whole: true}
			if got := a.claimParts(&node{size: 100}, []*builtPart{p})[p]; got != tt.known {
				t.Errorf("known: %v, want %v", got, tt.known)
			}
		})
	}
}

// TestWayOf gives each way to build an object one of its own, the bytes of a field in no other.
func TestWayOf(t *testing.T) {
	in := &node{hash: Hash{2}, size: 9, blob: true}
	of := func(op, params string, inputs ...any) *node {
		n := &node{hash: Hash{1}, size: 9, recipe: &Recipe{Op: op, Params: []byte(params)}}
		for _, i := range inputs {
			if c, ok := i.(*node); ok {
				n.inputs, n.recipe.Inputs = append(n.inputs, c), append(n.recipe.Inputs, RefTo(c.hash, c.size))
			} else {
				n.inputs, n.recipe.Inputs = append(n.inputs, nil), append(n.recipe.Inputs, InputSpec{Data: []byte(i.(string))})
			}
		}
		return n
	}
	seen := map[Hash]string{}
	for name, n := range map[string]*node{
		"a blob":                    {hash: Hash{1}, size: 9, blob: true},
		"no inputs":                 of("x@1", "{}"),
		"another op":                of("x@2", "{}"),
		"other params":              of("x@1", `{"a":1}`),
		"an input":                  of("x@1", "{}", in),
		"another":                   of("x@1", "{}", &node{hash: Hash{3}, size: 9, blob: true}),
		"built, not read":           of("x@1", "{}", &node{hash: Hash{2}, size: 9, recipe: &Recipe{Op: "y@1", Params: []byte("{}")}}),
		"twice":                     of("x@1", "{}", in, in),
		"data":                      of("x@1", "{}", "ab"),
		"data in two":               of("x@1", "{}", "a", "b"),
		"data after":                of("x@1", "{}", in, "ab"),
		"data before":               of("x@1", "{}", "ab", in),
		"data like the next's head": of("x@1", "{}", "a", "data\x01\x00\x00\x00\x00\x00\x00\x00b"),
		"params that run on":        of("x@1", "{}data"),
	} {
		id := wayOf(n, map[*node]way{}).id
		if was, ok := seen[id]; ok {
			t.Errorf("%s: the way of %s", name, was)
		}
		seen[id] = name
		if again := wayOf(n, map[*node]way{}).id; again != id {
			t.Errorf("%s: another way when asked again", name)
		}
	}
}
