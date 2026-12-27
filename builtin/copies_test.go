package builtin

import (
	"bytes"
	"context"
	"io"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/lzma"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// TestCopiesOfSlowStreams checks which built-in objects are kept as built: an update package's
// LZMA streams, not the package, nor what faster ops build.
func TestCopiesOfSlowStreams(t *testing.T) {
	ctx := context.Background()
	st, err := fsstore.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := reassemble.New(st, Registry(), reassemble.WithCopiesMinFree(0))
	defer a.Close()
	tr := makeTar([]file{{"a", bytes.Repeat([]byte("some text "), 9000)}, {"b.bin", machineCode(t, 1<<20)}})
	pkg := makeEFD(lzma.Settings{Finder: "bt4", Nice: 64}, tr)
	d, err := a.Ingest(ctx, bytes.NewReader(pkg), reassemble.Hint{Path: "x.mld"})
	if err != nil {
		t.Fatal(err)
	}
	gz := makeGzip(tr)
	if _, err := a.Ingest(ctx, bytes.NewReader(gz), reassemble.Hint{Path: "x.gz"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Prove(ctx); err != nil { // releasing what was kept to prove
		t.Fatal(err)
	}
	cs, err := a.Copies()
	if err != nil {
		t.Fatal(err)
	}
	var ops []string
	for _, c := range cs {
		rs, err := st.Recipes(c.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			ops = append(ops, r.Op)
		}
	}
	if !slices.Equal(ops, []string{"lzma@1"}) {
		t.Fatalf("copies of what %v build, want one of lzma@1", ops)
	}
	p, err := a.Plan(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(p.Inputs, func(s *reassemble.PlanStep) bool { return s != nil && s.ID == cs[0].ID && s.Source == "copy" }) {
		t.Error("the package is not read through its stream's copy")
	}
	r, err := a.OpenRange(ctx, d.ID, 1000, 400_000)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, pkg[1000:][:min(400_000, len(pkg)-1000)]) {
		t.Errorf("a range of it: %d bytes, %v", len(got), err)
	}
	if _, err := a.Verify(ctx, d.ID, false); err != nil {
		t.Error(err)
	}
}
