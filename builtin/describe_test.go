package builtin

import "testing"

func TestDescribe(t *testing.T) {
	r := Registry()
	for _, op := range r.Ops() {
		if r.Describe(op.ID().String()) == "" {
			t.Errorf("%s says nothing of what it does", op.ID())
		}
	}
	for id, want := range map[string]string{
		"hdiffpatch@1": "Kept as the difference from a similar file",
		"hdiffpatch@9": "",
		"none@1":       "",
		"":             "",
	} {
		if got := r.Describe(id); got != want {
			t.Errorf("%q: %q, want %q", id, got, want)
		}
	}
}
