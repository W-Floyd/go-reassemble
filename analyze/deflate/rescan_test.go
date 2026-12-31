//go:build cgo

package deflate_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	rf "github.com/W-Floyd/go-rankflate"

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

// A stream preflate refuses goes to rankflate if large enough, unless rankflate is off. One left
// opaque is offered to rankflate, once, by a rescan that has it take more: those with a recipe
// are left alone.
func TestRescanRankflateFrom(t *testing.T) {
	defer deflate.SetRankflate(64<<20, 64<<10)()
	var words bytes.Buffer
	r := rand.New(rand.NewPCG(5, 6))
	for range 200000 {
		fmt.Fprintf(&words, "w%d ", int(r.ExpFloat64()*200))
	}
	// Numbers of four bytes, most of them small: preflate finds no chain length for what is made of them.
	var numbers bytes.Buffer
	for i := range 200000 {
		binary.Write(&numbers, binary.LittleEndian, uint32(r.ExpFloat64()*20)<<(8*(i%3)))
		if i%50 == 0 {
			numbers.Write(make([]byte, r.IntN(600)))
		}
	}
	const large = 64 << 20
	type taken struct{ from, refused int64 } // rankflate-from, and rankflateRefused
	for _, tt := range []struct {
		name          string
		text          []byte
		level         int
		was, now      taken
		before, after []string // the stream's ops
		tried         int      // by the rescan
	}{
		{"preflate refuses, from lowered", words.Bytes(), 1, taken{large, large}, taken{1, large}, nil, []string{"rankflate@1"}, 1},
		{"preflate takes, from lowered", words.Bytes(), 6, taken{large, large}, taken{1, large}, []string{"preflate@1"}, []string{"preflate@1"}, 0},
		{"preflate refuses, then rankflate takes those", words.Bytes(), 1, taken{large, large}, taken{large, 1}, nil, []string{"rankflate@1"}, 1},
		{"preflate takes, then rankflate those it refuses", words.Bytes(), 6, taken{large, large}, taken{large, 1}, []string{"preflate@1"}, []string{"preflate@1"}, 0},
		{"rankflate takes what preflate refuses", words.Bytes(), 1, taken{large, 1}, taken{large, 1}, []string{"rankflate@1"}, []string{"rankflate@1"}, 0},
		{"too small for rankflate", words.Bytes(), 1, taken{large, 32 << 20}, taken{large, 32 << 20}, nil, nil, 0},
		{"preflate finds no chain length", numbers.Bytes(), 6, taken{large, large}, taken{large, 1}, nil, []string{"rankflate@1"}, 1},
		{"rankflate off", words.Bytes(), 1, taken{0, 1}, taken{0, 1}, nil, nil, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			set := func(s taken) {
				deflate.SetRankflateFrom(s.from)
				deflate.SetRankflateRefused(s.refused)
			}
			defer deflate.SetRankflateRefused(0)()
			set(tt.was)
			var gz bytes.Buffer
			w, _ := gzip.NewWriterLevel(&gz, tt.level)
			w.Write(tt.text)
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
			set(tt.now)
			check("changed", tt.after, tt.tried)
			check("again", tt.after, 0)
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), gz.Bytes()) {
				t.Errorf("rebuild: %v", err)
			}
		})
	}
}

// TestRankflateFromSetWhileIngesting checks that every stream refused is recorded as tried
// with the rankflate-from its ingest began with, whatever it is set to at the first.
func TestRankflateFromSetWhileIngesting(t *testing.T) {
	defer deflate.SetRankflate(1, 64<<10)()
	defer deflate.SetAnalyze(func(context.Context, io.ReaderAt, int64, io.Writer, io.Writer, *rf.Options) (*rf.Result, error) {
		deflate.SetRankflateFrom(2)
		return nil, errors.New("refused")
	})()
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	for i := range uint64(2) {
		var words, gz bytes.Buffer
		r := rand.New(rand.NewPCG(5, i))
		for range 200000 {
			fmt.Fprintf(&words, "w%d ", int(r.ExpFloat64()*200))
		}
		w, _ := gzip.NewWriterLevel(&gz, 1) // which preflate refuses
		w.Write(words.Bytes())
		w.Close()
		tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("%d.gz", i), Mode: 0o644, Size: int64(gz.Len())})
		tw.Write(gz.Bytes())
	}
	tw.Close()
	ctx := context.Background()
	a := newArchive(t, memstore.New(), builtin.Registry(), reassemble.WithConcurrency(1))
	if _, err := a.Ingest(ctx, &out, reassemble.Hint{Path: "x.tar"}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		from  int64
		tried int
	}{{1, 0}, {2, 2}} {
		deflate.SetRankflateFrom(tt.from)
		if rep, err := a.Rescan(ctx); err != nil || rep.Tried != tt.tried {
			t.Errorf("rescan from %d: %d tried (%v), want %d", tt.from, rep.Tried, err, tt.tried)
		}
	}
}
