//go:build cgo

package deflate_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/internal/puretest"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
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

// Lowering RankflateFrom offers rankflate, once, the streams preflate refused, and leaves alone
// those with a recipe.
func TestRescanRankflateFrom(t *testing.T) {
	defer deflate.SetRankflate(64<<20, 64<<10)()
	var words bytes.Buffer
	r := rand.New(rand.NewPCG(5, 6))
	for range 200000 {
		fmt.Fprintf(&words, "w%d ", int(r.ExpFloat64()*200))
	}
	for _, tt := range []struct {
		name          string
		level         int
		before, after []string // the stream's ops
	}{
		{"preflate refuses", 1, nil, []string{"rankflate@1"}},
		{"preflate takes", 6, []string{"preflate@1"}, []string{"preflate@1"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			deflate.RankflateFrom = 64 << 20
			var gz bytes.Buffer
			w, _ := gzip.NewWriterLevel(&gz, tt.level)
			w.Write(words.Bytes())
			w.Close()
			ctx := context.Background()
			st := memstore.New()
			a := newArchive(t, st, builtin.Registry())
			d, err := a.Ingest(ctx, bytes.NewReader(gz.Bytes()), reassemble.Hint{Path: "x.gz"})
			if err != nil {
				t.Fatal(err)
			}
			check := func(when string, want []string, tried int) {
				t.Helper()
				rep, err := a.Rescan(ctx)
				if err != nil || rep.Tried != tried || rep.Revised != 0 {
					t.Errorf("%s: rescan: %+v, %v, want %d tried, none revised", when, rep, err, tried)
				}
				var got []string
				if err := st.AllRecipes(func(r *reassemble.Recipe) error {
					if r.Meta.Analyzer == "deflate@1" {
						got = append(got, r.Op)
					}
					return nil
				}); err != nil || !slices.Equal(got, want) {
					t.Errorf("%s: %q (%v), want %q", when, got, err, want)
				}
			}
			check("as it was", tt.before, 0)
			deflate.RankflateFrom = 1
			check("lowered", tt.after, len(tt.after)-len(tt.before))
			check("again", tt.after, 0)
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), gz.Bytes()) {
				t.Errorf("rebuild: %v", err)
			}
		})
	}
}
