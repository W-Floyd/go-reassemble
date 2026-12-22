//go:build cgo

package deflate_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/internal/puretest"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// A stream a build without cgo left opaque is decomposed by this one's rescan; the other then
// finds, by CheckOps, that it lacks the op. The store is written by such a build.
func TestRescanOfNoCgo(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip(err)
	}
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	for i := range 5000 {
		fmt.Fprintf(w, "line %d of some plain text\n", i)
	}
	w.Close()
	in, dir := filepath.Join(t.TempDir(), "x.gz"), filepath.Join(t.TempDir(), "store")
	if err := os.WriteFile(in, gz.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestWriteStore$", ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "REASSEMBLE_TEST_IN="+in, "REASSEMBLE_TEST_STORE="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	st, err := fsstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ops := func() map[string]int {
		n := map[string]int{}
		if err := st.AllRecipes(func(r *reassemble.Recipe) error { n[r.Meta.Analyzer]++; return nil }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	pure := newArchive(t, st, puretest.Registry())
	if n := ops(); n["gzip@1"] != 1 || n["deflate@1"] != 0 {
		t.Fatalf("written without cgo: %v, want the gzip opened and its stream opaque", n)
	}
	if err := pure.CheckOps(); err != nil {
		t.Errorf("its own store: %v", err)
	}
	a := newArchive(t, st, builtin.Registry())
	if rep, err := a.Rescan(context.Background()); err != nil || rep.Decomposed != 1 {
		t.Errorf("rescan: %+v, %v, want the stream decomposed", rep, err)
	}
	if n := ops(); n["deflate@1"] != 1 {
		t.Errorf("rescanned: %v, want a recipe of deflate's", n)
	}
	h, err := st.Ref("x")
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := a.Build(context.Background(), h, &got); err != nil || !bytes.Equal(got.Bytes(), gz.Bytes()) {
		t.Errorf("rebuild: %v", err)
	}
	var lacks reassemble.UnbuildableOpsError
	if err := pure.CheckOps(); !errors.As(err, &lacks) {
		t.Errorf("without cgo, after: %v, want the ops it lacks", err)
	}
}
