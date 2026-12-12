package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// copyOp writes its one inline input back out: enough to let a recipe build its target, with
// a throughput that sets the recipe's estimated cost so domination can be exercised.
type copyOp struct {
	id      reassemble.OpID
	through float64
}

func (o copyOp) ID() reassemble.OpID        { return o.id }
func (o copyOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: o.through} }
func (o copyOp) Check(_ json.RawMessage, inputs []int64, size int64) error {
	if len(inputs) != 1 || inputs[0] != size {
		return errors.New("copy: one input of the target size")
	}
	return nil
}
func (copyOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, _ int64, w io.Writer) error {
	rc, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	_, err = io.Copy(w, rc)
	return err
}

func copyRecipe(t *testing.T, op string, body []byte, params string) *reassemble.Recipe {
	t.Helper()
	dg := reassemble.NewDigester()
	dg.Write(body)
	return &reassemble.Recipe{
		Schema: reassemble.SchemaVersion,
		Target: reassemble.TargetOf(dg.Sum()),
		Op:     op,
		Params: json.RawMessage(params),
		Inputs: []reassemble.InputSpec{{Data: body}},
	}
}

func TestPruneRecipes(t *testing.T) {
	body := []byte("the object these recipes all build, byte for byte")
	dg := reassemble.NewDigester()
	dg.Write(body)
	target := dg.Sum().SHA256

	tests := []struct {
		name    string
		recipes []*reassemble.Recipe // all for the same target
		pruned  int
		kept    []string // ops that must remain, in any order
	}{
		{
			// Same inline input, so neither needs anything the other does not; the faster op
			// wins and the slower recipe is dropped.
			name: "cheaper op wins",
			recipes: []*reassemble.Recipe{
				copyRecipe(t, "copy-fast@1", body, "{}"),
				copyRecipe(t, "copy-slow@1", body, "{}"),
			},
			pruned: 1,
			kept:   []string{"copy-fast@1"},
		},
		{
			// Equal cost and inputs: one of the pair survives, the other goes, so an object is
			// never left with redundant equals.
			name: "equal recipes keep one",
			recipes: []*reassemble.Recipe{
				copyRecipe(t, "copy-fast@1", body, "{}"),
				copyRecipe(t, "copy-fast@1", body, `{"salt":1}`),
			},
			pruned: 1,
			kept:   []string{"copy-fast@1"},
		},
		{
			// An unregistered op is never costed, so it neither drops nor is dropped: the
			// registered recipe stays beside it untouched.
			name: "unregistered op is left alone",
			recipes: []*reassemble.Recipe{
				copyRecipe(t, "copy-fast@1", body, "{}"),
				copyRecipe(t, "ghost@1", body, "{}"),
			},
			pruned: 0,
			kept:   []string{"copy-fast@1", "ghost@1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(copyOp{reassemble.OpID{Name: "copy-fast", Version: 1}, 1 << 30}); err != nil {
				t.Fatal(err)
			}
			if err := reg.RegisterOp(copyOp{reassemble.OpID{Name: "copy-slow", Version: 1}, 1 << 10}); err != nil {
				t.Fatal(err)
			}
			for _, r := range tt.recipes {
				if _, err := st.PutRecipe(r); err != nil {
					t.Fatal(err)
				}
			}
			a := reassemble.New(st, reg, reassemble.WithLog(t.Logf))
			rep, err := a.PruneRecipes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if rep.Pruned != tt.pruned {
				t.Errorf("pruned %d, want %d", rep.Pruned, tt.pruned)
			}
			rs, err := st.Recipes(target)
			if err != nil {
				t.Fatal(err)
			}
			var ops []string
			for _, r := range rs {
				ops = append(ops, r.Op)
			}
			if !sameSet(ops, tt.kept) {
				t.Errorf("kept %v, want %v", ops, tt.kept)
			}
			// Whatever survives, the object still builds byte for byte.
			var got bytes.Buffer
			if err := a.Build(context.Background(), target, &got); err != nil || !bytes.Equal(got.Bytes(), body) {
				t.Fatalf("rebuild differs (%v)", err)
			}
		})
	}
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]int{}
	for _, s := range a {
		m[s]++
	}
	for _, s := range b {
		m[s]--
	}
	for _, n := range m {
		if n != 0 {
			return false
		}
	}
	return true
}
