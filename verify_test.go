package reassemble_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestVerifyNamesBroken verifies an object built from an inner recipe of a stored leaf:
// whole, it passes; with the leaf's bytes changed, inner objects are built unhashed but the
// output's SHA-256 fails, and Verify names the inner object that first went wrong.
func TestVerifyNamesBroken(t *testing.T) {
	tests := []struct {
		name   string
		leaf   string // the leaf's stored bytes, under the hash of "hello world"
		wantIn string // in the error; "" for none
	}{
		{"intact", "hello world", ""},
		{"leaf changed", "HELLO world", "inner"},
		{"leaf a different size", "hello", "inner"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(catOp{}); err != nil {
				t.Fatal(err)
			}
			leaf := st.PutBlob([]byte("hello world"))
			recipe := func(content string, inputs ...reassemble.InputSpec) *reassemble.Recipe {
				dg := reassemble.NewDigester(reassemble.DefaultHash)
				dg.Write([]byte(content))
				r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(dg.Sum()),
					Op: catOp{}.ID().String(), Params: json.RawMessage("{}"), Inputs: inputs}
				if _, err := st.PutRecipe(r); err != nil {
					t.Fatal(err)
				}
				return r
			}
			inner := recipe("hello world!", reassemble.RefTo(leaf.ID, leaf.Size), reassemble.InputSpec{Data: []byte("!")})
			top := recipe("hello world!?", reassemble.RefTo(inner.Target.ID, inner.Target.Size), reassemble.InputSpec{Data: []byte("?")})
			if tt.leaf != "hello world" {
				if err := st.DeleteBlob(leaf.ID); err != nil {
					t.Fatal(err)
				}
				tf, _ := st.CreateTemp()
				tf.Write([]byte(tt.leaf))
				if err := st.AdoptBlob(tf, leaf); err != nil {
					t.Skipf("store refuses the changed leaf: %v", err)
				}
			}
			a := reassemble.New(st, reg)
			for _, aliases := range []bool{false, true} {
				_, err := a.Verify(context.Background(), top.Target.ID, aliases)
				switch want := map[string]string{"inner": inner.Target.ID.String()}[tt.wantIn]; {
				case want == "" && err != nil:
					t.Errorf("aliases %v: %v", aliases, err)
				case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
					t.Errorf("aliases %v: error %v, want it to name %s", aliases, err, want)
				}
			}
		})
	}
}
