package fsstore

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// A rebase renames its version's records and drops other versions', once; a store holding
// work it cannot rename is refused and left as it was.
func TestRebase(t *testing.T) {
	obj, other := reassemble.Hash{1}, reassemble.Hash{2}
	recipe := func(op, analyzer string) *reassemble.Recipe {
		return &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.Target{ID: obj, Size: 3},
			Op: op, Params: json.RawMessage(`{}`), Inputs: []reassemble.InputSpec{{Data: []byte("abc")}},
			Meta: &reassemble.Meta{Analyzer: analyzer}}
	}
	type state struct {
		ops, analyzers []string // of obj's recipes
		tried, delta   []string // obj's under kind "deflate", other's under pack's
		views          []string // by
	}
	before := state{[]string{"x@2"}, []string{"y@5"}, []string{"y@3#fp", "y@5", "z@1"}, []string{"x@1 def", "x@2 abc"}, []string{"y@4", "y@5"}}
	for _, tt := range []struct {
		name    string
		recipe  *reassemble.Recipe
		marked  bool // created after the rebase
		rebases []reassemble.Rebase
		want    state
		err     string
	}{
		{"analyzer", recipe("x@2", "y@5"), false, []reassemble.Rebase{{reassemble.RebaseAnalyzer, "y", 5, 1}},
			state{[]string{"x@2"}, []string{"y@1"}, []string{"y@1", "z@1"}, before.delta, []string{"y@1"}}, ""},
		{"op", recipe("x@2", "y@5"), false, []reassemble.Rebase{{reassemble.RebaseOp, "x", 2, 1}},
			state{[]string{"x@1"}, []string{"y@5"}, before.tried, []string{"x@1 abc"}, before.views}, ""},
		{"both", recipe("x@2", "y@5"), false, []reassemble.Rebase{{reassemble.RebaseOp, "x", 2, 1}, {reassemble.RebaseAnalyzer, "y", 5, 1}},
			state{[]string{"x@1"}, []string{"y@1"}, []string{"y@1", "z@1"}, []string{"x@1 abc"}, []string{"y@1"}}, ""},
		{"not rescanned", recipe("x@2", "y@3"), false, []reassemble.Rebase{{reassemble.RebaseAnalyzer, "y", 5, 1}},
			state{[]string{"x@2"}, []string{"y@3"}, before.tried, before.delta, before.views}, "rescan first"},
		{"op still in use", recipe("x@1", "y@5"), false, []reassemble.Rebase{{reassemble.RebaseOp, "x", 2, 1}},
			state{[]string{"x@1"}, []string{"y@5"}, before.tried, before.delta, before.views}, "nothing could build it"},
		{"created after", recipe("x@2", "y@5"), true, []reassemble.Rebase{{reassemble.RebaseAnalyzer, "y", 5, 1}}, before, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, err := InitWith(t.TempDir(), Settings{})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if tt.marked {
				if err := s.MarkRebased(tt.rebases); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.PutRecipe(tt.recipe); err != nil {
				t.Fatal(err)
			}
			if err := s.AddTried(obj, "deflate", before.tried); err != nil {
				t.Fatal(err)
			}
			if err := s.AddTried(other, triedDelta, before.delta); err != nil {
				t.Fatal(err)
			}
			for _, by := range before.views {
				if err := s.AddView(reassemble.View{Of: other, ID: obj, Name: "v", By: by}); err != nil {
					t.Fatal(err)
				}
			}
			for round := range 2 { // the second applies nothing
				reps, err := s.Rebase(tt.rebases)
				if tt.err != "" {
					if err == nil || !strings.Contains(err.Error(), tt.err) {
						t.Fatalf("err %v, want %q", err, tt.err)
					}
				} else if err != nil {
					t.Fatal(err)
				} else if round == 1 && len(reps) != 0 {
					t.Errorf("applied again: %+v", reps)
				}
			}
			var got state
			rs, err := s.Recipes(obj)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rs {
				got.ops = append(got.ops, r.Op)
				got.analyzers = append(got.analyzers, r.Meta.Analyzer)
			}
			if got.tried, err = s.Tried(obj, "deflate"); err != nil {
				t.Fatal(err)
			}
			if got.delta, err = s.Tried(other, triedDelta); err != nil {
				t.Fatal(err)
			}
			vs, err := s.ViewsOf(obj)
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range vs {
				got.views = append(got.views, v.By)
			}
			slices.Sort(got.views)
			for _, c := range []struct {
				what      string
				got, want []string
			}{{"ops", got.ops, tt.want.ops}, {"analyzers", got.analyzers, tt.want.analyzers}, {"tried", got.tried, tt.want.tried},
				{"delta tried", got.delta, tt.want.delta}, {"views", got.views, tt.want.views}} {
				if !slices.Equal(c.got, c.want) {
					t.Errorf("%s: %q, want %q", c.what, c.got, c.want)
				}
			}
		})
	}
}
