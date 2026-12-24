//go:build cgo

package deflate_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	rankflate "github.com/W-Floyd/go-rankflate"
	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/builtin"
	izlib "github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// zlibGzip wraps a raw stream the pinned zlib makes in a gzip member.
func zlibGzip(plain []byte, p izlib.Params) []byte {
	raw, err := izlib.Deflate(nil, plain, p)
	if err != nil {
		panic(err)
	}
	b := append([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3}, raw...)
	b = binary.LittleEndian.AppendUint32(b, crc32.ChecksumIEEE(plain))
	return binary.LittleEndian.AppendUint32(b, uint32(len(plain)))
}

// Every path decomposes a gzip into the same plain text and rebuilds it: zlib's own
// streams by zlib@1, others by preflate, large ones split, or cut into groups analyzed at
// once (parallel: never falling back to split, in several groups), or by rankflate in
// chunks (never falling back to preflate).
func TestAnalyze(t *testing.T) {
	retries := deflate.FrameRetries()
	defer func() {
		if deflate.FrameRetries() == retries && !t.Failed() {
			t.Error("no stream was retried in larger frames: the row past a frame is vacuous")
		}
	}()
	var text bytes.Buffer
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 20000 {
		fmt.Fprintf(&text, "line %d of some plain text, repeated with a counter %x\n", i, r.Uint64()>>r.IntN(64))
	}
	goGzip := func(level int) []byte {
		var gz bytes.Buffer
		w, _ := gzip.NewWriterLevel(&gz, level)
		w.Write(text.Bytes())
		w.Close()
		return gz.Bytes()
	}
	// sevenZip is nil without 7-Zip.
	sevenZip := func(level int) []byte {
		cmd := exec.Command("7zz", "a", "-tgzip", fmt.Sprint("-mx=", level), "-si", "-so", "x.gz")
		cmd.Stdin = bytes.NewReader(text.Bytes())
		gz, err := cmd.Output()
		if errors.Is(err, exec.ErrNotFound) {
			return nil
		} else if err != nil {
			t.Fatal(err)
		}
		n := 10
		if gz[3] == 8 { // a name: the members here have none
			n += bytes.IndexByte(gz[10:], 0) + 1
		}
		return slices.Concat([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3}, gz[n:])
	}
	// libdeflate is nil without libdeflate-gzip.
	libdeflate := func(level int) []byte {
		cmd := exec.Command("libdeflate-gzip", fmt.Sprint("-", level), "-c")
		cmd.Stdin = bytes.NewReader(text.Bytes())
		gz, err := cmd.Output()
		if errors.Is(err, exec.ErrNotFound) {
			return nil
		} else if err != nil {
			t.Fatal(err)
		}
		return gz
	}
	for _, tt := range []struct {
		name       string
		splitAbove int64
		data       []byte
		op         string // the deflate stream's recipe
		parallel   bool
		rankflate  bool
		noHold     bool // WithProofHold(0): a stream proven as it is analyzed
		// resumed: on disk, the first ingest stopped once rankflate journaled a few chunks,
		// the next resuming from them
		resumed bool
	}{
		{"stream", 1 << 62, goGzip(gzip.DefaultCompression), "preflate@1", false, false, false, false},
		{"split", 0, goGzip(gzip.DefaultCompression), "preflate@1", false, false, false, false},
		{"split, stored blocks", 0, goGzip(gzip.NoCompression), "preflate@1", false, false, false, false},
		{"split, best", 0, goGzip(gzip.BestCompression), "preflate@1", false, false, false, false},
		{"parallel", 0, goGzip(gzip.DefaultCompression), "preflate@1", true, false, false, false},
		{"parallel, best", 0, goGzip(gzip.BestCompression), "preflate@1", true, false, false, false},
		{"parallel, fastest", 0, goGzip(gzip.BestSpeed), "preflate@1", true, false, false, false},
		{"parallel, stored blocks", 0, goGzip(gzip.NoCompression), "preflate@1", true, false, false, false},
		{"zlib -6", 1 << 62, zlibGzip(text.Bytes(), izlib.Params{Level: 6, WindowBits: -15, MemLevel: 8}), "zlib@1", false, false, false, false},
		{"zlib -9", 1 << 62, zlibGzip(text.Bytes(), izlib.Params{Level: 9, WindowBits: -15, MemLevel: 8}), "zlib@1", false, false, false, false},
		{"zlib -6, memLevel 9: not tried per stream", 1 << 62, zlibGzip(text.Bytes(), izlib.Params{Level: 6, WindowBits: -15, MemLevel: 9}), "preflate@1", false, false, false, false},
		{"zlib -6, filtered", 1 << 62, zlibGzip(text.Bytes(), izlib.Params{Level: 6, WindowBits: -15, MemLevel: 8, Strategy: 1}), "preflate@1", false, false, false, false},
		{"parallel, position-determined", 0, zlibGzip(text.Bytes(), izlib.Params{Level: 6, WindowBits: -15, MemLevel: 9}), "preflate@1", true, false, false, false},
		{"rankflate", 1 << 62, goGzip(gzip.DefaultCompression), "rankflate@1", false, true, false, false},
		{"rankflate, best", 1 << 62, goGzip(gzip.BestCompression), "rankflate@1", false, true, false, false},
		{"rankflate, fastest", 1 << 62, goGzip(gzip.BestSpeed), "rankflate@1", false, true, false, false},
		{"rankflate, stored blocks", 1 << 62, goGzip(gzip.NoCompression), "rankflate@1", false, true, false, false},
		{"rankflate, zlib -6", 1 << 62, zlibGzip(text.Bytes(), izlib.Params{Level: 6, WindowBits: -15, MemLevel: 9}), "rankflate@1", false, true, false, false},
		{"rankflate, 7-Zip -5", 1 << 62, sevenZip(5), "rankflate@1", false, true, false, false},
		{"rankflate, 7-Zip -9", 1 << 62, sevenZip(9), "rankflate@1", false, true, false, false},
		{"rankflate, libdeflate -12", 1 << 62, libdeflate(12), "rankflate@1", false, true, false, false},
		{"rankflate, interrupted and resumed", 1 << 62, goGzip(gzip.DefaultCompression), "rankflate@1", false, true, false, true},
		{"rankflate, proven as analyzed", 1 << 62, goGzip(gzip.DefaultCompression), "rankflate@1", false, true, true, false},
		{"stream, proven as analyzed", 1 << 62, goGzip(gzip.DefaultCompression), "preflate@1", false, false, true, false},
		{"parallel, proven as analyzed", 0, goGzip(gzip.DefaultCompression), "preflate@1", true, false, true, false},
		// A block of a 1 MiB run of zeros, past the test's frame: analyzed in larger frames.
		{"one block past a frame", 1 << 62, zlibGzip(slices.Concat(text.Bytes(), make([]byte, 1<<20), text.Bytes()), izlib.Params{Level: 6, WindowBits: -15, MemLevel: 9}), "preflate@1", false, false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.data == nil {
				t.Skip("no 7zz or libdeflate-gzip")
			}
			defer deflate.SetSplitAbove(tt.splitAbove)()
			// Frames of 512 KiB, retried at 1.5 MiB for a block past one: several frames in a
			// stream of a MiB or more, whichever way it went.
			defer deflate.SetPreflateFrame(512<<10, 1536<<10)()
			// Off, or groups of 64 KiB warmed from 40 KiB, cut at block boundaries: several groups
			// in a stream of a few hundred KiB.
			if tt.parallel {
				defer deflate.SetParallel(4, 64<<10, 40<<10)()
			} else {
				defer deflate.SetParallel(0, 0, 0)()
			}
			// Off, or chunks of 64 KiB: several in a stream of a few hundred KiB.
			if tt.rankflate {
				defer deflate.SetRankflate(1, 64<<10)()
			} else {
				defer deflate.SetRankflate(0, 0)()
			}
			fallbacks, _ := deflate.ParallelStats()
			rfFallbacks := deflate.RankflateFallbacks()
			gz := bytes.NewBuffer(tt.data)
			var st reassemble.Store = memstore.New()
			var fs *fsstore.Store
			if tt.resumed {
				var err error
				if fs, err = fsstore.Init(t.TempDir()); err != nil {
					t.Fatal(err)
				}
				st = fs
				ictx, stop := context.WithCancel(context.Background())
				defer deflate.SetResume(1, func(k int) {
					if k == 1 {
						stop()
					}
				})()
				if _, err := newArchive(t, st, builtin.Registry()).Ingest(ictx, bytes.NewReader(tt.data), reassemble.Hint{Path: "x.gz"}); err == nil {
					t.Fatal("the first ingest was not stopped")
				}
			}
			resumed := deflate.RankflateResumed()
			var mu sync.Mutex
			var lines []string
			logf := func(format string, args ...any) {
				t.Logf(format, args...)
				mu.Lock()
				lines = append(lines, fmt.Sprintf(format, args...))
				mu.Unlock()
			}
			var analyses []reassemble.TaskStatus // the deflate analyzer's, as they ended
			obs := func(e reassemble.Event) {
				if e, ok := e.(reassemble.TaskEnded); ok && e.Status.Kind == "analyze" && strings.HasPrefix(e.Status.Name, "deflate") {
					mu.Lock()
					analyses = append(analyses, e.Status)
					mu.Unlock()
				}
			}
			opts := []reassemble.Option{reassemble.WithLog(logf), reassemble.WithObserver(obs), reassemble.WithProgressMin(0), reassemble.WithIngestProofs(false)}
			if tt.noHold {
				opts = append(opts, reassemble.WithProofHold(0))
			}
			a := newArchive(t, st, builtin.Registry(), opts...)
			ctx := context.Background()
			d, err := a.Ingest(ctx, bytes.NewReader(gz.Bytes()), reassemble.Hint{Path: "x.gz"})
			if err != nil {
				t.Fatal(err)
			}
			// Held, a preflate or rankflate stream's recipe is provisional until a build proves
			// it; what follows reads it through the recipe.
			rep, err := a.Prove(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if held := tt.op != "zlib@1" && !tt.noHold; rep.Proven != map[bool]int{true: 1}[held] || rep.Disproven != 0 {
				t.Errorf("proofs: %d proven, %d disproven; want 1 if held (%v)", rep.Proven, rep.Disproven, held)
			}
			zr, err := gzip.NewReader(bytes.NewReader(tt.data))
			if err != nil {
				t.Fatal(err)
			}
			dg := reassemble.NewDigester(reassemble.DefaultHash)
			if _, err := io.Copy(dg, zr); err != nil {
				t.Fatal(err)
			}
			if ok, err := a.Exists(dg.Sum().ID); err != nil || !ok {
				t.Fatalf("plain text not stored: %v", err)
			}
			if _, err := st.BlobSize(d.ID); err == nil {
				t.Error("the gzip is stored whole")
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Fatalf("rebuild: %v", err)
			}
			// Ranges rebuild from the frames and chunks that own them (the index), on every path:
			// with the range cache, which later ranges find frames in, and without.
			optest.RandomRanges(t, a, d.ID, tt.data, 1, 24)
			optest.RandomRanges(t, newArchive(t, st, builtin.Registry(), reassemble.WithRangeCache(0)), d.ID, tt.data, 2, 24)
			var ops []string
			var idx reassemble.InputSpec // preflate@1's index, of a streamSize-byte stream
			var streamSize int64
			if err := st.AllRecipes(func(r *reassemble.Recipe) error {
				if r.Op != "splice@1" && r.Op != "tar@1" {
					ops = append(ops, r.Op)
				}
				if r.Op == "preflate@1" || r.Op == "rankflate@1" {
					idx, streamSize = r.Inputs[2], r.Target.Size
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if len(ops) != 1 || ops[0] != tt.op {
				t.Errorf("stream decomposed by %v, want %s", ops, tt.op)
			}
			if tt.op == "preflate@1" || tt.op == "rankflate@1" {
				b := idx.Data
				if idx.Ref != nil {
					r, _, err := a.Open(ctx, idx.Ref.ID)
					if err != nil {
						t.Fatal(err)
					}
					b, _ = io.ReadAll(r)
					r.Close()
				}
				// Its index covers the stream: a frame per group in parallel, several chunks, and in
				// order more than one frame (one is the whole stream, past any frame size).
				if tt.op == "preflate@1" {
					x, err := preflate.ParseIndex(b)
					if err != nil || x.Size != streamSize || tt.parallel && len(x.Frames) < 3 || len(x.Frames) < 2 {
						t.Errorf("frame index of %d frames for %d of %d bytes: %v", len(x.Frames), x.Size, streamSize, err)
					}
				} else {
					var x rankflate.Index
					err := x.Parse(b)
					if err != nil || x.End != streamSize || len(x.Chunks) < 3 {
						t.Errorf("rankflate index of %d chunks for %d of %d bytes: %v", len(x.Chunks), x.End, streamSize, err)
					}
				}
			}
			// Preflate's and rankflate's progress counts the whole stream (byZlib, for
			// small streams only, reports none).
			if len(analyses) == 0 {
				t.Error("no deflate analysis task")
			}
			for _, st := range analyses {
				if tt.op == "zlib@1" {
					break
				}
				if st.Total == 0 || st.Done != st.Total {
					t.Errorf("deflate analysis ended at %d of %d", st.Done, st.Total)
				}
			}
			if n := deflate.RankflateResumed() - resumed; tt.resumed != (n >= 2) {
				t.Errorf("%d chunks resumed", n)
			}
			if fs != nil {
				if left, _ := os.ReadDir(filepath.Join(fs.Dir(), "resume")); len(left) != 0 {
					t.Errorf("journals left: %v", left)
				}
			}
			if f := deflate.RankflateFallbacks(); f != rfFallbacks {
				t.Errorf("rankflate fell back to preflate %d times", f-rfFallbacks)
			}
			if f, groups := deflate.ParallelStats(); tt.parallel && (f != fallbacks || groups < 3) {
				t.Errorf("parallel: %d fallbacks, %d groups", f-fallbacks, groups)
			} else if tt.parallel {
				// The path taken is logged, with the groups analyzed.
				want := fmt.Sprintf("groups=%d", groups)
				if !slices.ContainsFunc(lines, func(l string) bool {
					return strings.Contains(l, "analyzed in groups at once") && strings.Contains(l, want)
				}) {
					t.Errorf("no log of %s analyzed in groups", want)
				}
			}
			// Each path tells a container where the stream ends (Hint.End), also when what it
			// was given runs past it, as a container's guess may: here the gzip trailer.
			var emu sync.Mutex
			var ends []int64
			raw := tt.data[10:] // past the 10-byte header every member here has
			end := func(n int64) {
				emu.Lock()
				ends = append(ends, n)
				emu.Unlock()
			}
			if _, err := newArchive(t, memstore.New(), builtin.Registry()).Ingest(ctx, bytes.NewReader(raw), reassemble.Hint{Path: "x", Kind: deflate.Kind, End: end}); err != nil {
				t.Fatal(err)
			}
			if want := int64(len(raw) - 8); len(ends) == 0 || slices.ContainsFunc(ends, func(n int64) bool { return n != want }) {
				t.Errorf("stream ends reported %v, want %d", ends, want)
			}
		})
	}
}

// A redo by op moves deflate streams off preflate to what deflate proposes now, rankflate
// for those it takes first, and keeps the preflate recipe of one it cannot: deflate, asked
// to avoid preflate, fails rather than analyze it again with preflate, and an analyzer that
// proposes the avoided op anyway leaves the old recipe in place. One by side information
// replaces a recipe holding that much only with a smaller one.
func TestRedoOp(t *testing.T) {
	var text bytes.Buffer
	r := rand.New(rand.NewPCG(7, 8))
	for i := range 20000 {
		fmt.Fprintf(&text, "line %d of some plain text, repeated with a counter %x\n", i, r.Uint64()>>r.IntN(64))
	}
	var gz bytes.Buffer
	w, _ := gzip.NewWriterLevel(&gz, gzip.DefaultCompression)
	w.Write(text.Bytes())
	w.Close()
	poor := rankflate.Params{K: 4, NiceLength: 8, MaxDist: 32768 - 262}
	worse := rankflate.Params{K: 1, NiceLength: 4, MaxDist: 32768 - 262}
	for _, tt := range []struct {
		name     string
		from     int64 // rankflate-from for the redo (0: off)
		minSize  int64
		ignore   bool // deflate proposes preflate's recipe though asked not to
		selected int
		op       string // the stream's recipe after
		revised  int
		// side, if set, redoes by it a stream stored by rankflate with poor parameters;
		// params are the redo's (nil: fitted).
		side   float64
		params *rankflate.Params
	}{
		{"taken by rankflate", 1, 1, false, 1, "rankflate@1", 1, 0, nil},
		{"under the minimum size", 1, 1 << 40, false, 0, "preflate@1", 0, 0, nil},
		{"rankflate off: kept", 0, 1, false, 1, "preflate@1", 0, 0, nil},
		{"avoided op proposed anyway: kept", 0, 1, true, 1, "preflate@1", 0, 0, nil},
		{"much side information: replaced", 1, 1, false, 1, "rankflate@1", 1, 0.01, nil},
		{"less than asked for", 1, 1, false, 0, "rankflate@1", 0, 0.9, nil},
		{"much, under the minimum size", 1, 1 << 40, false, 0, "rankflate@1", 0, 0.01, nil},
		{"none smaller: kept", 1, 1, false, 1, "rankflate@1", 0, 0.01, &worse},
	} {
		t.Run(tt.name, func(t *testing.T) {
			defer deflate.SetParallel(0, 0, 0)()
			defer deflate.SetRankflate(0, 0)()
			var params *rankflate.Params
			defer deflate.SetAnalyze(func(ctx context.Context, r io.ReaderAt, size int64, plain, side io.Writer, o *rankflate.Options) (*rankflate.Result, error) {
				o.Params, o.MaxSide = params, 0
				return rankflate.AnalyzeStream(ctx, r, size, plain, side, o)
			})()
			before := "preflate@1"
			if tt.side > 0 {
				before, params = "rankflate@1", &poor
				deflate.SetRankflate(1, 64<<10)
			}
			st := memstore.New()
			reg := builtin.Registry()
			a := newArchive(t, st, reg, reassemble.WithProofHold(0))
			ctx := context.Background()
			d, err := a.Ingest(ctx, bytes.NewReader(gz.Bytes()), reassemble.Hint{Path: "x.gz"})
			if err != nil {
				t.Fatal(err)
			}
			stream := func() (ops []string, size int64) {
				st.AllRecipes(func(r *reassemble.Recipe) error {
					if r.Meta != nil && strings.HasPrefix(r.Meta.Analyzer, "deflate@") {
						ops, size = append(ops, r.Op), r.Target.Size
					}
					return nil
				})
				return ops, size
			}
			if ops, _ := stream(); !slices.Equal(ops, []string{before}) {
				t.Fatalf("ingested as %q, want %s", ops, before)
			}
			params = tt.params
			deflate.SetRankflate(tt.from, 64<<10)
			if tt.ignore {
				if err := reg.ReplaceAnalyzer(heedless{}); err != nil {
					t.Fatal(err)
				}
				// Other frames: a recipe unlike the one stored, which would replace it.
				defer deflate.SetPreflateFrame(256<<10, 768<<10)()
			}
			o := reassemble.RedoOp(before, tt.minSize)
			if tt.side > 0 {
				o = reassemble.RedoSide(before, tt.minSize, tt.side)
			}
			o.DryRun = true
			rep, err := a.RedoWith(ctx, "deflate", o)
			_, size := stream()
			if err != nil || rep.Selected != tt.selected || rep.SelectedBytes != int64(tt.selected)*size || rep.Tried != 0 {
				t.Fatalf("dry run: %+v, %v; want %d selected of %d bytes each, none tried", rep, err, tt.selected, size)
			}
			o.DryRun = false
			rep, err = a.RedoWith(ctx, "deflate", o)
			if err != nil || rep.Tried != tt.selected || rep.Revised != tt.revised {
				t.Errorf("redo: %+v, %v; want %d tried, %d revised", rep, err, tt.selected, tt.revised)
			}
			if ops, _ := stream(); !slices.Equal(ops, []string{tt.op}) {
				t.Errorf("after redo: %q, want %s", ops, tt.op)
			}
			optest.RandomRanges(t, a, d.ID, gz.Bytes(), 1, 4)
		})
	}
}

// heedless is deflate analyzing as if no op were avoided.
type heedless struct{ deflate.Analyzer }

func (h heedless) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	return h.Analyzer.Analyze(context.Background(), obj, emit)
}
