package deflate_test

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"regexp"
	"slices"
	"sync/atomic"
	"testing"

	rankflate "github.com/W-Floyd/go-rankflate"
	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/internal/buildtest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// newArchive is reassemble.New, closed when tb ends.
func newArchive(tb testing.TB, st reassemble.Store, reg *reassemble.Registry, opts ...reassemble.Option) *reassemble.Archive {
	a := reassemble.New(st, reg, opts...)
	tb.Cleanup(func() { a.Close() })
	buildtest.AtEnd(tb, a)
	return a
}

// TestRankflatePriors: a gzip's or zip's members, as ingest or a rescan reaches them, take the
// parameters rankflate fitted on another from the same encoder, and not one from another
// encoder or another file, nor one its own stream was too costly with; a stream too costly with
// one is analyzed once more without; every file rebuilds either way.
func TestRankflatePriors(t *testing.T) {
	defer deflate.SetRankflate(1, 64<<10)()
	var text bytes.Buffer
	r := rand.New(rand.NewPCG(5, 6))
	for i := range 20000 {
		fmt.Fprintf(&text, "line %d of some plain text, repeated with a counter %x\n", i, r.Uint64()>>r.IntN(64))
	}
	half := text.Len() / 2
	member := func(level int, plain []byte) []byte {
		var gz bytes.Buffer
		w, _ := gzip.NewWriterLevel(&gz, level)
		w.Write(plain)
		w.Close()
		return gz.Bytes()
	}
	first, second := text.Bytes()[:half], text.Bytes()[half:]
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	for i, b := range [][]byte{first, second} {
		w, _ := zw.Create(fmt.Sprint(i, ".txt"))
		w.Write(b)
	}
	zw.Close()
	alike := slices.Concat(member(gzip.DefaultCompression, first), member(gzip.DefaultCompression, second))
	for _, tt := range []struct {
		name   string
		files  [][]byte // ingested in turn
		ext    string
		effort reassemble.Effort // ingest's; but for EffortFull, then decomposed by a rescan
		priors int64             // streams that took a prior
		// fails is what the call'th analysis, given priors or not, fails with once all is written.
		fails func(call int, priors bool) error
		calls int // analyses
		taken int // streams rankflate has a recipe for
	}{
		{"members alike", [][]byte{alike}, ".gz", reassemble.EffortFull, 1, nil, 2, 2},
		{"the first too costly", [][]byte{alike}, ".gz", reassemble.EffortFull, 0, func(call int, _ bool) error {
			if call == 1 {
				return rankflate.ErrTooCostly
			}
			return nil
		}, 2, 1},
		{"the prior too costly", [][]byte{alike}, ".gz", reassemble.EffortFull, 0, func(_ int, priors bool) error {
			if priors {
				return rankflate.ErrPriorTooCostly
			}
			return nil
		}, 3, 2},
		{"too costly with a prior and without", [][]byte{alike}, ".gz", reassemble.EffortFull, 0, func(call int, _ bool) error {
			if call > 1 {
				return rankflate.ErrPriorTooCostly
			}
			return nil
		}, 3, 1},
		{"members unalike", [][]byte{slices.Concat(member(gzip.DefaultCompression, first), member(gzip.BestSpeed, second))}, ".gz", reassemble.EffortFull, 0, nil, 2, 2},
		{"two gzips", [][]byte{member(gzip.DefaultCompression, first), member(gzip.DefaultCompression, second)}, ".gz", reassemble.EffortFull, 0, nil, 2, 2},
		{"zip members", [][]byte{zbuf.Bytes()}, ".zip", reassemble.EffortFull, 1, nil, 2, 2},
		// The zip whole, then opened by the rescan; its members, then offered to deflate by it.
		{"zip stored, then a rescan", [][]byte{zbuf.Bytes()}, ".zip", reassemble.EffortStore, 1, nil, 2, 2},
		{"zip members stored, then a rescan", [][]byte{zbuf.Bytes()}, ".zip", reassemble.EffortExpose, 1, nil, 2, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := memstore.New()
			opts := []reassemble.Option{reassemble.WithIngestProofs(false), reassemble.WithEffort(tt.effort)}
			if tt.fails != nil {
				opts = append(opts, reassemble.WithConcurrency(1)) // the second begun once the first has failed
			}
			a := newArchive(t, st, registry(), opts...)
			before := deflate.RankflatePriors()
			var calls atomic.Int64
			defer deflate.SetAnalyze(func(ctx context.Context, r io.ReaderAt, size int64, plain, side io.Writer, o *rankflate.Options) (*rankflate.Result, error) {
				call := int(calls.Add(1))
				res, err := rankflate.AnalyzeStream(ctx, r, size, plain, side, o)
				if err == nil && tt.fails != nil {
					err = tt.fails(call, len(o.Priors) > 0)
				}
				return res, err
			})()
			for i, data := range tt.files {
				d, err := a.Ingest(ctx, bytes.NewReader(data), reassemble.Hint{Path: fmt.Sprint(i, tt.ext)})
				if err != nil {
					t.Fatal(err)
				}
				if tt.effort != reassemble.EffortFull {
					if _, err := newArchive(t, st, registry()).Rescan(ctx); err != nil {
						t.Fatal(err)
					}
				}
				var got bytes.Buffer
				if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), data) {
					t.Fatalf("file %d: rebuild: %v", i, err)
				}
			}
			if n := deflate.RankflatePriors() - before; n != tt.priors {
				t.Errorf("%d streams took a prior, want %d", n, tt.priors)
			}
			taken := 0
			if err := st.AllRecipes(func(r *reassemble.Recipe) error {
				if r.Op == "rankflate@1" {
					taken++
				}
				return nil
			}); err != nil || taken != tt.taken || int(calls.Load()) != tt.calls {
				t.Errorf("rankflate took %d streams in %d analyses (%v), want %d in %d", taken, calls.Load(), err, tt.taken, tt.calls)
			}
		})
	}
}

func TestRankflateRev(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`go-rankflate v\S+-` + deflate.RankflateRev + `\n`).Match(mod) {
		t.Errorf("rankflateRev %s is not the revision go.mod pins", deflate.RankflateRev)
	}
}
