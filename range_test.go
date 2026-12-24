package reassemble_test

import (
	"time"

	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sync/errgroup"
	"io"
	"math"
	"math/rand"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/chunktree"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestOpenRange checks OpenRange gives exactly Build's bytes at [off, off+n), for a stored
// blob, an object a recipe builds from blobs, one a Ranged op builds, and a splice over a
// stored blob and a built object: at the edges of the range, past the end, and at zero and
// negative bounds.
func TestOpenRange(t *testing.T) {
	st := memstore.New()
	reg := reassemble.NewRegistry()
	for _, op := range []reassemble.Op{catOp{}, patternOp{}, splice.Op{}} {
		if err := reg.RegisterOp(op); err != nil {
			t.Fatal(err)
		}
	}
	a := newArchive(t, st, reg)

	// No two fixtures may share content: identical hashes would let one path stand in for
	// another — the planner picks the cheapest plan for a hash, so a shared fixture could
	// pass every check below without exercising all three build paths.
	blob := make([]byte, 1000)
	for i := range blob {
		blob[i] = byte(i*31 + 7)
	}
	bh := st.PutBlob(blob).ID

	// cat over two blobs of its own content: built, and not Ranged, so OpenRange falls
	// back to building whole.
	catContent := make([]byte, 1000)
	for i := range catContent {
		catContent[i] = byte(i*17 + 3)
	}
	part := len(catContent) / 2
	left, right := catContent[:part], catContent[part:]
	lh, rh := st.PutBlob(left).ID, st.PutBlob(right).ID
	ch := putRecipe(t, st, catOp{}.ID(), catContent, json.RawMessage("{}"),
		reassemble.RefTo(lh, int64(len(left))), reassemble.RefTo(rh, int64(len(right))))

	// pattern: built by a Ranged op, which serves the range itself. Its content is
	// patternOp's own bytes at a length no other fixture has, so it cannot stand in for
	// the stored or cat-built paths.
	patContent := make([]byte, 1200)
	for i := range patContent {
		patContent[i] = patternByte(int64(i))
	}
	ph := putRecipe(t, st, patternOp{}.ID(), patContent, json.RawMessage("{}"))

	// splice over the blob and an object built by cat: a segment of the built input reads
	// it through its own build, which is not Ranged.
	mid := make([]byte, 200)
	for i := range mid {
		mid[i] = byte(i*13 + 5)
	}
	l2, r2 := st.PutBlob(mid[:100]).ID, st.PutBlob(mid[100:]).ID
	mh := putRecipe(t, st, catOp{}.ID(), mid, json.RawMessage("{}"),
		reassemble.RefTo(l2, 100), reassemble.RefTo(r2, 100))
	segs := []splice.Segment{{0, 100, 50}, {splice.Zeros, 0, 20}, {1, 30, 70}}
	params, err := json.Marshal(splice.Params{Segments: segs})
	if err != nil {
		t.Fatal(err)
	}
	spliced := append(append([]byte{}, blob[100:150]...), make([]byte, 20)...)
	spliced = append(spliced, mid[30:100]...)
	sh := putRecipe(t, st, splice.ID, spliced, params,
		reassemble.RefTo(bh, int64(len(blob))), reassemble.RefTo(mh, int64(len(mid))))

	fixtures := []struct {
		name string
		h    reassemble.Hash
	}{
		{"stored blob", bh},
		{"cat-built", ch},
		{"pattern-built", ph},
		{"spliced", sh},
	}
	for i := range fixtures {
		for j := i + 1; j < len(fixtures); j++ {
			if fixtures[i].h == fixtures[j].h {
				t.Fatalf("%s and %s share hash %x", fixtures[i].name, fixtures[j].name, fixtures[j].h)
			}
		}
	}

	checkOpenRange(t, a, bh, blob)
	checkOpenRange(t, a, ch, catContent)
	checkOpenRange(t, a, ph, patContent)
	checkOpenRange(t, a, sh, spliced)
}

func checkOpenRange(t *testing.T, a *reassemble.Archive, h reassemble.Hash, content []byte) {
	t.Helper()
	size := int64(len(content))
	tests := []struct {
		off, n  int64
		wantErr bool
	}{
		{off: 0, n: 10},
		{off: 1, n: 1},
		{off: size / 2, n: 7},
		{off: size - 1, n: 1},
		{off: size - 1, n: 10},   // clamped to the end
		{off: size - 3, n: size}, // clamped, from near the end
		{off: 0, n: size},
		{off: size, n: 5},                 // at the end: empty
		{off: size + 100, n: 5},           // past the end: empty
		{off: size / 2, n: 0},             // empty
		{off: 0, n: math.MaxInt64},        // clamped to the end, without off+n wrapping
		{off: size / 2, n: math.MaxInt64}, // the same, from mid-object
		{off: -1, n: 5, wantErr: true},
		{off: 5, n: -1, wantErr: true},
	}
	for _, tt := range tests {
		r, err := a.OpenRange(context.Background(), h, tt.off, tt.n)
		if tt.wantErr {
			if err == nil {
				r.Close()
				t.Errorf("[%d, +%d): no error, want one", tt.off, tt.n)
			}
			continue
		}
		if err != nil {
			t.Fatalf("[%d, +%d): %v", tt.off, tt.n, err)
		}
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("[%d, +%d): reading: %v", tt.off, tt.n, err)
		}
		r.Close()
		hi := tt.off + min(tt.n, size-tt.off) // clamped without off+n wrapping
		want := []byte{}
		if tt.off < hi {
			want = content[tt.off:hi]
		}
		if !bytes.Equal(got, want) {
			t.Errorf("[%d, +%d): got %d bytes %q, want %q", tt.off, tt.n, len(got), got[:min(len(got), 16)], want[:min(len(want), 16)])
		}
	}
}

func putRecipe(t *testing.T, st reassemble.Store, op reassemble.OpID, content []byte, params json.RawMessage, inputs ...reassemble.InputSpec) reassemble.Hash {
	t.Helper()
	dg := reassemble.NewDigester(reassemble.DefaultHash)
	dg.Write(content)
	if inputs == nil {
		inputs = []reassemble.InputSpec{}
	}
	r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(dg.Sum()),
		Op: op.String(), Params: params, Inputs: inputs}
	if _, err := st.PutRecipe(r); err != nil {
		t.Fatal(err)
	}
	return r.Target.ID
}

// patternOp fills its output with a function of each byte's absolute offset, so any range
// of it is built without building what comes before: a Ranged op with no inputs.
type patternOp struct{}

func (patternOp) ID() reassemble.OpID        { return reassemble.OpID{Name: "pattern", Version: 1} }
func (patternOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1 << 30} }
func (patternOp) Check(_ json.RawMessage, inputs []int64, _ int64) error {
	if len(inputs) != 0 {
		return fmt.Errorf("pattern: %d inputs, want 0", len(inputs))
	}
	return nil
}

func patternByte(i int64) byte { return byte(i*31 + 7) }

func writePattern(w io.Writer, off, n int64) error {
	return writePatternWith(patternByte, w, off, n)
}

func writePatternWith(fn func(int64) byte, w io.Writer, off, n int64) error {
	buf := make([]byte, 64<<10)
	for n > 0 {
		k := min(n, int64(len(buf)))
		for i := range k {
			buf[i] = fn(off + int64(i))
		}
		if _, err := w.Write(buf[:k]); err != nil {
			return err
		}
		off, n = off+k, n-k
	}
	return nil
}

func (patternOp) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, size int64, w io.Writer) error {
	return writePattern(w, 0, size)
}

func (patternOp) BuildRange(_ context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, _, off, n int64, w io.Writer) error {
	return writePattern(w, off, n)
}

// otherPatternOp is a second Ranged op with its own byte function: its object's content
// is neither patternOp's nor any stored fixture's, so the random-invariant test's build
// paths are genuinely different, not one path serving the same bytes three times.
type otherPatternOp struct{}

func (otherPatternOp) ID() reassemble.OpID        { return reassemble.OpID{Name: "otherpattern", Version: 1} }
func (otherPatternOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1 << 30} }
func (otherPatternOp) Check(_ json.RawMessage, inputs []int64, _ int64) error {
	if len(inputs) != 0 {
		return fmt.Errorf("otherpattern: %d inputs, want 0", len(inputs))
	}
	return nil
}

func otherPatternByte(i int64) byte { return byte(i*53 + 29) }

func (otherPatternOp) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, size int64, w io.Writer) error {
	return writePatternWith(otherPatternByte, w, 0, size)
}

func (otherPatternOp) BuildRange(_ context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, _, off, n int64, w io.Writer) error {
	return writePatternWith(otherPatternByte, w, off, n)
}

// wholeCountOp is patternOp, counting builds of all of its output.
type wholeCountOp struct {
	patternOp
	whole *atomic.Int64
}

func (o wholeCountOp) Build(ctx context.Context, env reassemble.Env, p json.RawMessage, in []reassemble.Input, size int64, w io.Writer) error {
	o.whole.Add(1)
	return o.patternOp.Build(ctx, env, p, in, size, w)
}

// TestSpliceBuildsParts checks a splice of a small part of an input built on demand builds
// that part of it, and one of most of it, the input whole.
func TestSpliceBuildsParts(t *testing.T) {
	const size = 1 << 20
	var pattern bytes.Buffer
	writePattern(&pattern, 0, size)
	for _, tt := range []struct {
		segs  string
		cuts  [][2]int
		whole int64
	}{
		{"[[0,900000,1000]]", [][2]int{{900000, 1000}}, 0},
		{"[[0,900000,1000],[0,899000,1500],[0,900500,100]]", [][2]int{{900000, 1000}, {899000, 1500}, {900500, 100}}, 0},
		{"[[0,1000000,10],[0,3,10]]", [][2]int{{1000000, 10}, {3, 10}}, 1},
		{"[[0,1,1048575]]", [][2]int{{1, 1048575}}, 1},
	} {
		st := memstore.New()
		reg := reassemble.NewRegistry()
		var whole atomic.Int64
		reg.RegisterOp(wholeCountOp{whole: &whole})
		reg.RegisterOp(splice.Op{})
		in := putRecipe(t, st, patternOp{}.ID(), pattern.Bytes(), json.RawMessage("{}"))
		var want []byte
		for _, c := range tt.cuts {
			want = append(want, pattern.Bytes()[c[0]:c[0]+c[1]]...)
		}
		h := putRecipe(t, st, splice.Op{}.ID(), want, json.RawMessage(`{"segments":`+tt.segs+`}`), reassemble.RefTo(in, size))
		var got bytes.Buffer
		if err := newArchive(t, st, reg).Build(context.Background(), h, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
			t.Errorf("%s: %v, or wrong bytes", tt.segs, err)
		}
		if n := whole.Load(); n != tt.whole {
			t.Errorf("%s: input built whole %d times, want %d", tt.segs, n, tt.whole)
		}
	}
}

// TestOpenRangeStopsTheBuild checks the fallback for an op that is not Ranged stops the
// build once the range has been written, instead of building to the object's end.
func TestOpenRangeStopsTheBuild(t *testing.T) {
	st := memstore.New()
	reg := reassemble.NewRegistry()
	var written int64
	if err := reg.RegisterOp(slowOp{&written}); err != nil {
		t.Fatal(err)
	}
	const size = 16 << 20
	content := make([]byte, size)
	for i := range content {
		content[i] = byte(i)
	}
	h := putRecipe(t, st, slowOp{}.ID(), content, json.RawMessage("{}"))
	a := newArchive(t, st, reg)
	if _, err := a.Verify(context.Background(), h, false); err != nil { // records its range table
		t.Fatal(err)
	}

	written = 0
	r, err := a.OpenRange(context.Background(), h, 1<<20, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	if !bytes.Equal(got, content[1<<20:2<<20]) {
		t.Error("the range's bytes are not the object's")
	}
	if written > 3<<20 {
		t.Errorf("the build wrote %d bytes of a %d MiB object for its [1, +1) MiB range", written>>20, size>>20)
	}
}

// TestOpenRangeNeighbours checks ranges read one after another of an object whose op is not
// Ranged share one build of it, rather than each building it from the start.
func TestOpenRangeNeighbours(t *testing.T) {
	st := memstore.New()
	reg := reassemble.NewRegistry()
	var written int64
	if err := reg.RegisterOp(slowOp{&written}); err != nil {
		t.Fatal(err)
	}
	const size, blocks = 16 << 20, 8
	content := make([]byte, size)
	for i := range content {
		content[i] = byte(i)
	}
	h := putRecipe(t, st, slowOp{}.ID(), content, json.RawMessage("{}"))
	a := newArchive(t, st, reg)
	if _, err := a.Verify(context.Background(), h, false); err != nil { // records its range table
		t.Fatal(err)
	}
	written = 0
	for i := int64(1); i <= blocks; i++ {
		r, err := a.OpenRange(context.Background(), h, i<<20, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		r.Close()
		if err != nil || !bytes.Equal(got, content[i<<20:(i+1)<<20]) {
			t.Fatalf("block %d: not the object's bytes (%v)", i, err)
		}
	}
	if written > (blocks+3)<<20 {
		t.Errorf("%d ranges of 1 MiB in order built %d MiB", blocks, written>>20)
	}
}

// slowOp writes its output in 1 MiB chunks, recording how much, and stops when ctx is
// canceled: what a build the range is done with is stopped by.
type slowOp struct{ written *int64 }

func (slowOp) ID() reassemble.OpID                               { return reassemble.OpID{Name: "slow", Version: 1} }
func (slowOp) Estimate() reassemble.Speed                        { return reassemble.Speed{Throughput: 1 << 30} }
func (slowOp) Check(_ json.RawMessage, _ []int64, _ int64) error { return nil }

func (o slowOp) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, size int64, w io.Writer) error {
	buf := make([]byte, 1<<20)
	for i := range buf {
		buf[i] = byte(i)
	}
	var done int64
	for done < size {
		if err := ctx.Err(); err != nil {
			return err
		}
		k := min(size-done, int64(len(buf)))
		if _, err := w.Write(buf[:k]); err != nil {
			return err
		}
		done += k
		*o.written += k
	}
	return nil
}

// TestOpenRangeChecksWhatWasWritten checks OpenRange errors when a Ranged op writes
// fewer bytes than the range it promised, or more: a short write would otherwise end the
// pipe as a clean EOF, and an over-write pass unseen. The caller receives none of the group
// the failed build was writing: a group is served only once checked, and its build ended.
func TestOpenRangeChecksWhatWasWritten(t *testing.T) {
	for _, delta := range []int64{-1, 1} {
		st := memstore.New()
		reg := reassemble.NewRegistry()
		if err := reg.RegisterOp(shortOp{delta: delta, seed: 9}); err != nil {
			t.Fatal(err)
		}
		content := fill(9, 300)
		h := putRecipe(t, st, shortOp{delta: delta, seed: 9}.ID(), content, json.RawMessage("{}"))
		a := newArchive(t, st, reg)
		r, err := a.OpenRange(context.Background(), h, 0, int64(len(content)))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r) // the op's write is checked as the range is built
		r.Close()
		if err == nil {
			t.Fatalf("delta %d: no error for a range written %d bytes off", delta, delta)
		}
		if !strings.Contains(err.Error(), "wrote") {
			t.Errorf("delta %d: error %q does not say what was written", delta, err)
		}
		if len(got) != 0 {
			t.Errorf("delta %d: caller received %d bytes of a group whose build failed", delta, len(got))
		}
	}
}

// shortOp writes its object's fill bytes, but BuildRange writes its range delta bytes off,
// instead of exactly n bytes as Ranged promises: the misbehaving build the range checks
// must catch.
type shortOp struct {
	delta int64
	seed  byte // fill's seed: the op's object is fill(seed, size)
}

func (o shortOp) ID() reassemble.OpID {
	return reassemble.OpID{Name: fmt.Sprintf("short%d", o.delta), Version: 1}
}
func (shortOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1 << 30} }
func (shortOp) Check(_ json.RawMessage, inputs []int64, _ int64) error {
	if len(inputs) != 0 {
		return fmt.Errorf("short: %d inputs, want 0", len(inputs))
	}
	return nil
}

func (o shortOp) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, size int64, w io.Writer) error {
	return writePatternWith(fillByteFn(o.seed), w, 0, size)
}

func (o shortOp) BuildRange(_ context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, _, off, n int64, w io.Writer) error {
	return writePatternWith(fillByteFn(o.seed), w, off, n+o.delta)
}

func fillByteFn(seed byte) func(int64) byte {
	return func(i int64) byte { return fillByte(seed, i) }
}

// writePatternIgnoringErrors writes fn's bytes for [off, off+n), swallowing every write
// error: the misbehaving build where a refusal — or a downstream write error — is
// ignored, and only the counts behind limitWriter can catch it.
func writePatternIgnoringErrors(fn func(int64) byte, w io.Writer, off, n int64) {
	buf := make([]byte, 64<<10)
	for n > 0 {
		k := min(n, int64(len(buf)))
		for i := range k {
			buf[i] = fn(off + int64(i))
		}
		_, _ = w.Write(buf[:k])
		off, n = off+k, n-k
	}
}

// swallowOp writes its range delta bytes off, and ignores every write error instead of
// returning it: the misbehaving build where only the counts behind limitWriter can catch
// the miscount, because the op itself returns nil.
type swallowOp struct {
	delta int64
	seed  byte // fill's seed: the op's object is fill(seed, size)
}

func (o swallowOp) ID() reassemble.OpID {
	return reassemble.OpID{Name: fmt.Sprintf("swallow%d", o.delta), Version: 1}
}
func (swallowOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1 << 30} }
func (swallowOp) Check(_ json.RawMessage, inputs []int64, _ int64) error {
	if len(inputs) != 0 {
		return fmt.Errorf("swallow: %d inputs, want 0", len(inputs))
	}
	return nil
}

func (o swallowOp) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, size int64, w io.Writer) error {
	return writePatternWith(fillByteFn(o.seed), w, 0, size)
}

func (o swallowOp) BuildRange(_ context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, _, off, n int64, w io.Writer) error {
	writePatternIgnoringErrors(fillByteFn(o.seed), w, off, n+o.delta)
	return nil
}

// TestOpenRangeCatchesASwallowedRefusal checks the counts behind limitWriter still catch
// a Ranged op that swallows the write errors: an over-write's refusal and a short write
// must fail the range even when the op ignores them and returns nil — otherwise a
// truncated or over-long range would be served as if it were whole.
func TestOpenRangeCatchesASwallowedRefusal(t *testing.T) {
	for _, delta := range []int64{-1, 1} {
		st := memstore.New()
		reg := reassemble.NewRegistry()
		if err := reg.RegisterOp(swallowOp{delta: delta, seed: 9}); err != nil {
			t.Fatal(err)
		}
		content := fill(9, 300)
		h := putRecipe(t, st, swallowOp{delta: delta, seed: 9}.ID(), content, json.RawMessage("{}"))
		a := newArchive(t, st, reg)
		r, err := a.OpenRange(context.Background(), h, 0, int64(len(content)))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r) // the op's writes are checked as the range is built
		r.Close()
		if err == nil {
			t.Fatalf("delta %d: no error for a range written %d bytes off and swallowed", delta, delta)
		}
		if !strings.Contains(err.Error(), "wrote") {
			t.Errorf("delta %d: error %q does not say what was written", delta, err)
		}
		if len(got) != 0 {
			t.Errorf("delta %d: caller received %d bytes of a group whose build failed", delta, len(got))
		}
	}
}

// TestCopySegmentsRangeRejectsGaps checks CopySegmentsRange errors when the segments do
// not cover the range whole, instead of writing short and returning nil.
func TestCopySegmentsRangeRejectsGaps(t *testing.T) {
	in := sliceInput(fill(4, 500))
	segs := []reassemble.Segment{{Input: 0, Off: 0, Len: 100}, {Input: 0, Off: 150, Len: 100}}
	err := reassemble.CopySegmentsRange(context.Background(), []reassemble.Input{in}, segs, 0, 250, io.Discard)
	if err == nil {
		t.Fatal("no error for segments leaving a 50-byte gap")
	}
}

// TestCopySegmentsRangeRejectsOverflow checks CopySegmentsRange errors on a range whose
// end wraps int64, instead of cutting every segment away and reporting a short copy.
func TestCopySegmentsRangeRejectsOverflow(t *testing.T) {
	in := sliceInput(fill(4, 500))
	segs := []reassemble.Segment{{Input: 0, Off: 0, Len: 500}}
	err := reassemble.CopySegmentsRange(context.Background(), []reassemble.Input{in}, segs, math.MaxInt64-1, 2, io.Discard)
	if err == nil {
		t.Fatal("no error for a range whose end wraps int64")
	}
}

// TestCopySegmentsRange checks CopySegmentsRange gives exactly the bytes CopySegments
// writes at [off, off+n): zeros, inputs read again apart, many pieces, and ranges at the
// edges and across segments and zeros, with inputs built ahead or not.
func TestCopySegmentsRange(t *testing.T) {
	a, b, c := fill(1, 500), fill(2, 300), fill(3, 700)
	tests := []struct {
		name   string
		inputs []reassemble.Input
		segs   []reassemble.Segment
		ranges [][2]int64
	}{
		{
			name:   "one input, stored",
			inputs: []reassemble.Input{sliceInput(a)},
			segs:   []reassemble.Segment{{Input: 0, Off: 0, Len: 500}},
			ranges: [][2]int64{{0, 500}, {100, 100}, {499, 1}, {0, 1}, {250, 250}},
		},
		{
			name:   "one input, built",
			inputs: []reassemble.Input{&countInput{b: a}},
			segs:   []reassemble.Segment{{Input: 0, Off: 0, Len: 500}},
			ranges: [][2]int64{{0, 500}, {100, 100}, {499, 1}, {0, 1}, {250, 250}},
		},
		{
			name:   "zeros and two inputs",
			inputs: []reassemble.Input{&countInput{b: a}, sliceInput(b)},
			segs: []reassemble.Segment{
				{Input: -1, Len: 30}, {Input: 0, Off: 0, Len: 500},
				{Input: -1, Len: 20}, {Input: 1, Off: 0, Len: 300}, {Input: -1, Len: 10},
			},
			ranges: [][2]int64{{0, 860}, {25, 600}, {520, 30}, {530, 20}, {855, 5}, {30, 1}},
		},
		{
			name:   "input read again apart",
			inputs: []reassemble.Input{&countInput{b: a}},
			segs:   []reassemble.Segment{{Input: 0, Off: 0, Len: 100}, {Input: 0, Off: 300, Len: 100}},
			ranges: [][2]int64{{0, 200}, {50, 100}, {120, 80}, {199, 1}},
		},
		{
			name:   "fragmented, many pieces",
			inputs: []reassemble.Input{&countInput{b: a}, &countInput{b: b}, sliceInput(c)},
			segs: []reassemble.Segment{
				{Input: 0, Off: 0, Len: 40}, {Input: 1, Off: 0, Len: 60}, {Input: -1, Len: 10},
				{Input: 0, Off: 100, Len: 30}, {Input: 1, Off: 200, Len: 50}, {Input: 0, Off: 400, Len: 20},
				{Input: -1, Len: 5}, {Input: 2, Off: 0, Len: 10},
			},
			ranges: [][2]int64{{0, 225}, {35, 100}, {100, 30}, {220, 5}, {0, 1}, {40, 60}, {210, 15}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, ahead := range []int64{0, 256 << 20} {
				defer reassemble.SetBuildAhead(reassemble.SetBuildAhead(ahead))
				st := memstore.New()
				var whole bytes.Buffer
				if err := reassemble.CopySegments(context.Background(), st, tt.inputs, tt.segs, &whole); err != nil {
					t.Fatalf("build-ahead %d: %v", ahead, err)
				}
				for _, rg := range tt.ranges {
					var got bytes.Buffer
					if err := reassemble.CopySegmentsRange(context.Background(), tt.inputs, tt.segs, rg[0], rg[1], &got); err != nil {
						t.Fatalf("build-ahead %d: [%d, +%d): %v", ahead, rg[0], rg[1], err)
					}
					if want := whole.Bytes()[rg[0] : rg[0]+rg[1]]; !bytes.Equal(got.Bytes(), want) {
						t.Errorf("build-ahead %d: [%d, +%d) differs", ahead, rg[0], rg[1])
					}
				}
			}
		})
	}
}

// TestCopySegmentsRangeMerges checks pieces of one input that lie next to each other in it
// are read as one range, and pieces apart are not.
func TestCopySegmentsRangeMerges(t *testing.T) {
	tests := []struct {
		name  string
		segs  []reassemble.Segment
		off   int64
		n     int64
		want  int // OpenRange calls
		wantR int // ReaderAt calls
	}{
		{"adjacent", []reassemble.Segment{{Input: 0, Off: 0, Len: 100}, {Input: 0, Off: 100, Len: 100}}, 0, 200, 1, 0},
		{"adjacent, inside a range", []reassemble.Segment{{Input: 0, Off: 0, Len: 100}, {Input: 0, Off: 100, Len: 100}}, 25, 150, 1, 0},
		{"apart, zeros between", []reassemble.Segment{{Input: 0, Off: 0, Len: 100}, {Input: -1, Len: 50}, {Input: 0, Off: 150, Len: 50}}, 0, 200, 0, 1},
		{"apart, not next to each other", []reassemble.Segment{{Input: 0, Off: 0, Len: 100}, {Input: -1, Len: 50}, {Input: 0, Off: 200, Len: 50}}, 0, 200, 0, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := &countInput{b: fill(1, 500)}
			if err := reassemble.CopySegmentsRange(context.Background(), []reassemble.Input{in}, tt.segs, tt.off, tt.n, io.Discard); err != nil {
				t.Fatal(err)
			}
			if in.n != tt.want {
				t.Errorf("read in %d ranges, want %d", in.n, tt.want)
			}
			if in.nr != tt.wantR {
				t.Errorf("read with %d ReaderAt, want %d", in.nr, tt.wantR)
			}
		})
	}
}

// TestCopySegmentsRangeFragmented checks an input read in several pieces is opened once,
// with ReaderAt, not once per piece, and still writes the bytes in order.
func TestCopySegmentsRangeFragmented(t *testing.T) {
	for _, stored := range []bool{false, true} {
		testCopySegmentsRangeFragmented(t, stored)
	}
}

// testCopySegmentsRangeFragmented: stored or built, an input read in several pieces is
// opened once, each open of a stored one costing a lookup and a file open.
func testCopySegmentsRangeFragmented(t *testing.T, stored bool) {
	b := fill(3, 400)
	in := &countInput{b: b, stored: stored}
	segs := []reassemble.Segment{{Input: 0, Off: 0, Len: 60}, {Input: -1, Len: 60}, {Input: 0, Off: 120, Len: 40}, {Input: -1, Len: 10}, {Input: 0, Off: 300, Len: 40}}
	var got bytes.Buffer
	if err := reassemble.CopySegmentsRange(context.Background(), []reassemble.Input{in}, segs, 0, 210, &got); err != nil {
		t.Fatal(err)
	}
	zero := make([]byte, 70)
	want := bytes.Join([][]byte{b[:60], zero[:60], b[120:160], zero[:10], b[300:340]}, nil)
	if g := got.Bytes(); !bytes.Equal(g, want) {
		i := firstDiff(g, want)
		t.Errorf("wrote %d bytes, want %d: they differ at byte %d: got %q, want %q",
			len(g), len(want), i, g[i:min(i+8, len(g))], want[i:min(i+8, len(want))])
	}
	if in.n != 0 || in.nr != 1 {
		t.Errorf("stored %v: read with %d OpenRange and %d ReaderAt, want 0 and 1", stored, in.n, in.nr)
	}
}

// firstDiff is the first index where got and want differ, or the shorter length when one
// is a prefix of the other.
func firstDiff(got, want []byte) int {
	i := 0
	for i < min(len(got), len(want)) && got[i] == want[i] {
		i++
	}
	return i
}

// TestCopySegmentsRangeFragmentedErrors checks the fragmented path's failures: an input
// whose ReaderAt fails, one whose reader ends short of a piece, and a context canceled
// before the read begins.
func TestCopySegmentsRangeFragmentedErrors(t *testing.T) {
	b := fill(3, 400)
	// Three pieces of input 0, apart: the fragmented path, one ReaderAt for all of them.
	segs := []reassemble.Segment{{Input: 0, Off: 0, Len: 60}, {Input: -1, Len: 60}, {Input: 0, Off: 120, Len: 40}, {Input: -1, Len: 10}, {Input: 0, Off: 300, Len: 40}}

	t.Run("ReaderAt fails", func(t *testing.T) {
		in := &failReaderInput{b: b}
		err := reassemble.CopySegmentsRange(context.Background(), []reassemble.Input{in}, segs, 0, 210, io.Discard)
		if !errors.Is(err, errNoRandom) {
			t.Fatalf("error %v, want one wrapping errNoRandom", err)
		}
		if !strings.Contains(err.Error(), "[0, +60)") {
			t.Errorf("error %q does not say which piece failed", err)
		}
	})

	t.Run("reader ends short", func(t *testing.T) {
		in := &shortReaderInput{b: b, limit: 100} // the piece at [120, +40) runs past it
		err := reassemble.CopySegmentsRange(context.Background(), []reassemble.Input{in}, segs, 0, 210, io.Discard)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("error %v, want io.ErrUnexpectedEOF", err)
		}
		if !strings.Contains(err.Error(), "[120, +40)") {
			t.Errorf("error %q does not say which piece ran short", err)
		}
	})

	t.Run("context canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		in := &countInput{b: b}
		err := reassemble.CopySegmentsRange(ctx, []reassemble.Input{in}, segs, 0, 210, io.Discard)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error %v, want context.Canceled", err)
		}
		if in.n != 0 || in.nr != 0 {
			t.Errorf("read with %d OpenRange and %d ReaderAt for a canceled context, want 0 and 0", in.n, in.nr)
		}
	})
}

// TestCopySegmentsRangeMixed checks that an input read in one piece is still opened ahead
// and read through OpenRange while a fragmented one goes through ReaderAt: the
// reads[input] <= 1 guard keeps the two paths apart.
func TestCopySegmentsRangeMixed(t *testing.T) {
	defer reassemble.SetBuildAhead(reassemble.SetBuildAhead(256 << 20))
	frag, single := &countInput{b: fill(1, 400)}, &countInput{b: fill(2, 300)}
	// Input 0 is read in two pieces apart; input 1 in one piece.
	segs := []reassemble.Segment{{Input: 0, Off: 0, Len: 60}, {Input: 1, Off: 0, Len: 300}, {Input: -1, Len: 20}, {Input: 0, Off: 200, Len: 40}}
	var got bytes.Buffer
	if err := reassemble.CopySegmentsRange(context.Background(), []reassemble.Input{frag, single}, segs, 0, 420, &got); err != nil {
		t.Fatal(err)
	}
	want := bytes.Join([][]byte{frag.b[:60], single.b, make([]byte, 20), frag.b[200:240]}, nil)
	if g := got.Bytes(); !bytes.Equal(g, want) {
		i := firstDiff(g, want)
		t.Errorf("wrote %d bytes, want %d: they differ at byte %d", len(g), len(want), i)
	}
	if frag.nr != 1 || frag.n != 0 {
		t.Errorf("fragmented input read with %d OpenRange and %d ReaderAt, want 0 and 1", frag.n, frag.nr)
	}
	if single.nr != 0 || single.n != 1 {
		t.Errorf("single-piece input read with %d OpenRange and %d ReaderAt, want 1 and 0", single.n, single.nr)
	}
}

// TestBuildAheadSetWhileCopying checks that pieces copied while build-ahead was 0 are not
// opened again once it is on.
func TestBuildAheadSetWhileCopying(t *testing.T) {
	const inputs, size = 12, 100
	defer reassemble.SetBuildAhead(reassemble.SetBuildAhead(0))
	var in []reassemble.Input
	var segs []reassemble.Segment
	var want []byte
	for i := range inputs {
		c := &countInput{b: fill(byte(i+1), size)}
		in, want = append(in, c), append(want, c.b...)
		segs = append(segs, reassemble.Segment{Input: int64(i), Len: size})
	}
	got := &settingWriter{at: map[int]int64{7 * size: 256 << 20, 9 * size: 0, 11 * size: 256 << 20}}
	if err := reassemble.CopySegmentsRange(context.Background(), in, segs, 0, inputs*size, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.b.Bytes(), want) {
		t.Error("bytes differ")
	}
	for i, c := range in {
		if n := c.(*countInput).n; n != 1 {
			t.Errorf("input %d opened %d times", i, n)
		}
	}
}

// settingWriter sets build-ahead to at[n] once n bytes are written.
type settingWriter struct {
	b  bytes.Buffer
	at map[int]int64
}

func (w *settingWriter) Write(p []byte) (int, error) {
	if n, ok := w.at[w.b.Len()+len(p)]; ok {
		reassemble.SetBuildAhead(n)
	}
	return w.b.Write(p)
}

// errNoRandom is what failReaderInput's ReaderAt fails with.
var errNoRandom = errors.New("no random access")

// failReaderInput is bytes whose ReaderAt always fails.
type failReaderInput struct{ b []byte }

func (o *failReaderInput) Size() int64 { return int64(len(o.b)) }
func (o *failReaderInput) Open() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(o.b)), nil
}
func (o *failReaderInput) ReaderAt() (io.ReaderAt, error) {
	return nil, errNoRandom
}
func (o *failReaderInput) Stored() bool { return false }
func (o *failReaderInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	return nil, fmt.Errorf("unexpected OpenRange [%d, +%d)", off, n)
}

// shortReaderInput is bytes whose ReaderAt ends at limit bytes: a piece past it runs short.
type shortReaderInput struct {
	b     []byte
	limit int64
}

func (o *shortReaderInput) Size() int64 { return int64(len(o.b)) }
func (o *shortReaderInput) Open() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(o.b)), nil
}
func (o *shortReaderInput) Stored() bool { return false }
func (o *shortReaderInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	return nil, fmt.Errorf("unexpected OpenRange [%d, +%d)", off, n)
}
func (o *shortReaderInput) ReaderAt() (io.ReaderAt, error) {
	return io.NewSectionReader(bytes.NewReader(o.b), 0, o.limit), nil
}

// closeCountingInput is bytes that counts Close calls on the readers OpenRange and Open
// return: a piece's reader must be closed when the copy of it fails, not left for a
// deferred cleanup the piece has already been cleared from.
type closeCountingInput struct {
	b     []byte
	read  []byte // what an OpenRange reader gives (may be short); b when nil
	close int    // readers closed
}

func (o *closeCountingInput) Size() int64 { return int64(len(o.b)) }
func (o *closeCountingInput) Open() (io.ReadCloser, error) {
	return o.wrap(bytes.NewReader(o.b)), nil
}
func (o *closeCountingInput) ReaderAt() (io.ReaderAt, error) { return bytes.NewReader(o.b), nil }
func (o *closeCountingInput) Stored() bool                   { return false }
func (o *closeCountingInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	b := o.b
	if o.read != nil {
		b = o.read
	}
	if off >= int64(len(b)) {
		return o.wrap(bytes.NewReader(nil)), nil
	}
	return o.wrap(bytes.NewReader(b[off : off+min(n, int64(len(b))-off)])), nil
}
func (o *closeCountingInput) wrap(r io.Reader) io.ReadCloser {
	return closerFunc{Reader: r, f: func() error { o.close++; return nil }}
}

type closerFunc struct {
	io.Reader
	f func() error
}

func (c closerFunc) Close() error { return c.f() }

// TestCopySegmentsRangeClosesPieceOnCopyError checks a piece's reader is closed when the
// copy of it fails — a downstream write error or a reader that ends short — not left open
// by clearing the piece for the deferred cleanup.
func TestCopySegmentsRangeClosesPieceOnCopyError(t *testing.T) {
	b := fill(3, 100)
	segs := []reassemble.Segment{{Input: 0, Off: 0, Len: 100}}

	t.Run("downstream write error", func(t *testing.T) {
		in := &closeCountingInput{b: b}
		err := reassemble.CopySegmentsRange(context.Background(), []reassemble.Input{in}, segs, 0, 100, errWriter{fail: errors.New("disk gone"), after: 10})
		if err == nil {
			t.Fatal("no error for a downstream write that failed")
		}
		if in.close != 1 {
			t.Errorf("closed %d readers, want 1", in.close)
		}
	})

	t.Run("reader ends short", func(t *testing.T) {
		in := &closeCountingInput{b: b, read: b[:40]}
		err := reassemble.CopySegmentsRange(context.Background(), []reassemble.Input{in}, segs, 0, 100, io.Discard)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("error %v, want io.ErrUnexpectedEOF", err)
		}
		if in.close != 1 {
			t.Errorf("closed %d readers, want 1", in.close)
		}
	})
}

// errWriter accepts the first after bytes, then fails every write with fail.
type errWriter struct {
	after int
	fail  error
}

func (w errWriter) Write(p []byte) (int, error) {
	if len(p) <= w.after {
		return len(p), nil
	}
	return 0, w.fail
}

func fill(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = fillByte(seed, int64(i))
	}
	return b
}

// fillByte is byte i of fill(seed, n): content as a function of absolute offset, so a
// range of a fill-built object can be checked against the object's own bytes.
func fillByte(seed byte, i int64) byte {
	return byte(uint(seed)*131 + uint(i)*17 + uint(i)>>8)
}

// sliceInput is stored bytes.
type sliceInput []byte

func (b sliceInput) Size() int64                    { return int64(len(b)) }
func (b sliceInput) Open() (io.ReadCloser, error)   { return io.NopCloser(bytes.NewReader(b)), nil }
func (b sliceInput) ReaderAt() (io.ReaderAt, error) { return bytes.NewReader(b), nil }
func (b sliceInput) Stored() bool                   { return true }

func (b sliceInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	if off < 0 || n < 0 {
		return nil, fmt.Errorf("negative range [%d, +%d)", off, n)
	}
	if off >= int64(len(b)) {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return io.NopCloser(bytes.NewReader(b[off : off+min(n, int64(len(b))-off)])), nil
}

// countInput is bytes not stored, counting its OpenRange and ReaderAt calls.
type countInput struct {
	b      []byte
	n      int // OpenRange calls
	nr     int // ReaderAt calls
	stored bool
}

func (o *countInput) Size() int64 { return int64(len(o.b)) }
func (o *countInput) Open() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(o.b)), nil
}
func (o *countInput) ReaderAt() (io.ReaderAt, error) { o.nr++; return bytes.NewReader(o.b), nil }
func (o *countInput) Stored() bool                   { return o.stored }

func (o *countInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	o.n++
	if off < 0 || n < 0 {
		return nil, fmt.Errorf("negative range [%d, +%d)", off, n)
	}
	if off >= int64(len(o.b)) {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return io.NopCloser(bytes.NewReader(o.b[off : off+min(n, int64(len(o.b))-off)])), nil
}

// TestOpenBigBlob checks Open reads a stored blob of WithProgressMin's size and more: it
// pipes the blob through runInner, which made a build task named after the object's op —
// nil for a blob, which has none.
func TestOpenBigBlob(t *testing.T) {
	st := memstore.New()
	big := make([]byte, 70<<20)
	for i := range big {
		big[i] = byte(i * 7)
	}
	h := st.PutBlob(big).ID
	a := newArchive(t, st, reassemble.NewRegistry())
	r, size, err := a.Open(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	if size != int64(len(big)) || !bytes.Equal(got, big) {
		t.Errorf("read %d bytes of %d", len(got), size)
	}
}

// rangeAt checks one pair of bounds of the invariant TODO.md's step 5 states: OpenRange
// returns exactly Build's bytes at [off, off+n), clamped at the object's end.
func rangeAt(t *testing.T, a *reassemble.Archive, h reassemble.Hash, off, n int64, content []byte) {
	t.Helper()
	r, err := a.OpenRange(context.Background(), h, off, n)
	if err != nil {
		t.Fatalf("OpenRange([%d, +%d)): %v", off, n, err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("OpenRange([%d, +%d)): reading: %v", off, n, err)
	}
	r.Close()
	hi := off + min(n, int64(len(content))-off) // clamped without off+n wrapping
	want := []byte{}
	if off < hi {
		want = content[off:hi]
	}
	if !bytes.Equal(got, want) {
		t.Errorf("OpenRange([%d, +%d)): got %d bytes %q, want %q", off, n, len(got),
			got[:min(len(got), 16)], want[:min(len(want), 16)])
	}
}

// TestOpenRangeRandomInvariant checks the invariant at random bounds over a fixed seed: a
// stored blob, an object a recipe builds through an op that is not Ranged (OpenRange falls
// back to building whole), an object a Ranged op builds, and a splice whose segments come
// from all three. The bounds include the edges (0, size-1, size), ranges that cross
// segment and input boundaries, and n large enough to be clamped without wrapping.
func TestOpenRangeRandomInvariant(t *testing.T) {
	st := memstore.New()
	reg := reassemble.NewRegistry()
	for _, op := range []reassemble.Op{catOp{}, otherPatternOp{}, splice.Op{}} {
		if err := reg.RegisterOp(op); err != nil {
			t.Fatal(err)
		}
	}
	a := newArchive(t, st, reg)

	// stored: a prime-length blob, so no segment size below divides it.
	blob := make([]byte, 100_001)
	for i := range blob {
		blob[i] = patternByte(int64(i))
	}
	bh := st.PutBlob(blob).ID

	// built, and not Ranged: cat over three unequal blobs of its own content.
	catContent := make([]byte, 80_003)
	for i := range catContent {
		catContent[i] = byte(i*17 + 11)
	}
	parts := [][]byte{catContent[:30_000], catContent[30_000:60_000], catContent[60_000:]}
	refs := make([]reassemble.InputSpec, 0, len(parts))
	for _, p := range parts {
		refs = append(refs, reassemble.RefTo(st.PutBlob(p).ID, int64(len(p))))
	}
	ch := putRecipe(t, st, catOp{}.ID(), catContent, json.RawMessage("{}"), refs...)

	// built by a Ranged op, whose content is otherPatternOp's own: neither patternOp's
	// nor the stored blob's, so this path cannot stand in for the others.
	rangedContent := make([]byte, 90_007) // a different prime: no two fixtures share a length
	for i := range rangedContent {
		rangedContent[i] = otherPatternByte(int64(i))
	}
	ph := putRecipe(t, st, otherPatternOp{}.ID(), rangedContent, json.RawMessage("{}"))

	// splice over the stored blob, the cat-built object, zeros, and the Ranged-built
	// object: a range can start inside any segment and cross into the next.
	segs := []splice.Segment{
		{0, 20_000, 40_000},    // the stored blob
		{1, 10_000, 20_000},    // the cat-built object
		{splice.Zeros, 0, 500}, // zeros
		{2, 5_000, 30_000},     // the Ranged-built object
	}
	// In segment order: the stored blob, the cat-built object, zeros, the Ranged object.
	spl := append([]byte{}, blob[20_000:60_000]...)
	spl = append(spl, catContent[10_000:30_000]...)
	spl = append(spl, make([]byte, 500)...)
	spl = append(spl, rangedContent[5_000:35_000]...)
	params, err := json.Marshal(splice.Params{Segments: segs})
	if err != nil {
		t.Fatal(err)
	}
	sh := putRecipe(t, st, splice.ID, spl, params,
		reassemble.RefTo(bh, int64(len(blob))),
		reassemble.RefTo(ch, int64(len(catContent))),
		reassemble.RefTo(ph, int64(len(rangedContent))))

	// No two fixtures may share content: identical hashes would let one path stand in
	// for another, and the invariant could pass without exercising all of them.
	fixtures := []struct {
		name string
		h    reassemble.Hash
	}{
		{"stored blob", bh},
		{"built, not Ranged", ch},
		{"built, Ranged", ph},
		{"spliced", sh},
	}
	for i := range fixtures {
		for j := i + 1; j < len(fixtures); j++ {
			if fixtures[i].h == fixtures[j].h {
				t.Fatalf("%s and %s share hash %x", fixtures[i].name, fixtures[j].name, fixtures[i].h)
			}
		}
	}

	objs := []struct {
		name    string
		h       reassemble.Hash
		content []byte
	}{
		{"stored blob", bh, blob},
		{"built, not Ranged", ch, catContent},
		{"built, Ranged", ph, rangedContent},
		{"spliced", sh, spl},
	}
	rng := rand.New(rand.NewSource(2026)) // fixed seed: a failure is reproducible
	for _, o := range objs {
		size := int64(len(o.content))
		bounds := [][2]int64{
			{0, 1}, {0, size}, {size - 1, 1}, {size - 1, size}, {size, 0}, {size, 5}, {size + 100, 5},
			{0, 0}, {size / 2, 0}, {0, math.MaxInt64}, {size / 2, math.MaxInt64}, {size, math.MaxInt64},
		}
		for i := 0; i < 200; i++ {
			bounds = append(bounds, [2]int64{rng.Int63n(size + 101), rng.Int63n(size + 101)})
		}
		for _, b := range bounds {
			rangeAt(t, a, o.h, b[0], b[1], o.content)
		}
	}
}

// plainPatternOp is patternOp's output without BuildRange: the same bytes, built only
// whole. It exercises the fallback OpenRange takes for an op that is not Ranged — and the
// fallback's answer must equal the Ranged op's byte for byte.
type plainPatternOp struct{}

func (plainPatternOp) ID() reassemble.OpID        { return reassemble.OpID{Name: "pattern", Version: 1} }
func (plainPatternOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1 << 30} }
func (plainPatternOp) Check(_ json.RawMessage, inputs []int64, _ int64) error {
	if len(inputs) != 0 {
		return fmt.Errorf("pattern: %d inputs, want 0", len(inputs))
	}
	return nil
}
func (plainPatternOp) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, size int64, w io.Writer) error {
	return writePattern(w, 0, size)
}

// TestOpenRangeRangedEqualsFallback checks the two paths to a range agree byte for byte:
// the Ranged op serves [off, off+n) itself, and the fallback (an op without BuildRange)
// builds the object whole and skips the prefix — both must equal Build's bytes. The same
// op ID and recipe live in two archives with different registries over separate stores,
// so neither archive's path can stand in for the other's.
func TestOpenRangeRangedEqualsFallback(t *testing.T) {
	content := make([]byte, 500_003)
	for i := range content {
		content[i] = patternByte(int64(i))
	}
	mkArchive := func(op reassemble.Op) (*reassemble.Archive, reassemble.Hash) {
		st := memstore.New()
		reg := reassemble.NewRegistry()
		if err := reg.RegisterOp(op); err != nil {
			t.Fatal(err)
		}
		h := putRecipe(t, st, op.ID(), content, json.RawMessage("{}"))
		return newArchive(t, st, reg), h
	}
	ranged, rh := mkArchive(patternOp{})
	fallback, fh := mkArchive(plainPatternOp{})

	size := int64(len(content))
	rng := rand.New(rand.NewSource(7))
	bounds := [][2]int64{
		{0, 1}, {0, size}, {size - 1, 1}, {size - 1, size}, {size, 0}, {size, 5}, {size + 100, 5},
		{0, 0}, {size / 2, 0}, {0, math.MaxInt64}, {size / 2, math.MaxInt64}, {size, math.MaxInt64},
	}
	for i := 0; i < 100; i++ {
		bounds = append(bounds, [2]int64{rng.Int63n(size + 101), rng.Int63n(size + 101)})
	}
	readOne := func(a *reassemble.Archive, h reassemble.Hash, off, n int64) []byte {
		r, err := a.OpenRange(context.Background(), h, off, n)
		if err != nil {
			t.Fatalf("OpenRange([%d, +%d)): %v", off, n, err)
		}
		defer r.Close()
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("OpenRange([%d, +%d)): reading: %v", off, n, err)
		}
		return got
	}
	for _, b := range bounds {
		off, n := b[0], b[1]
		hi := off + min(n, size-off)
		want := []byte{}
		if off < hi {
			want = content[off:hi]
		}
		if g := readOne(ranged, rh, off, n); !bytes.Equal(g, want) {
			t.Errorf("ranged OpenRange([%d, +%d)): got %d bytes, want %d", off, n, len(g), len(want))
		}
		if g := readOne(fallback, fh, off, n); !bytes.Equal(g, want) {
			t.Errorf("fallback OpenRange([%d, +%d)): got %d bytes, want %d", off, n, len(g), len(want))
		}
	}
}

// flipOp is patternOp with byte at flipped in what BuildRange writes, and in what Build
// writes too if whole: an op whose range is wrong, with the right length.
type flipOp struct {
	at    int64
	whole bool
}

func (flipOp) ID() reassemble.OpID                         { return reassemble.OpID{Name: "flip", Version: 1} }
func (flipOp) Estimate() reassemble.Speed                  { return reassemble.Speed{Throughput: 1 << 30} }
func (flipOp) Check(json.RawMessage, []int64, int64) error { return nil }

func (o flipOp) write(w io.Writer, off, n int64) error {
	return writePatternWith(func(i int64) byte {
		if i == o.at {
			return ^patternByte(i)
		}
		return patternByte(i)
	}, w, off, n)
}

func (o flipOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, size int64, w io.Writer) error {
	if o.whole {
		return o.write(w, 0, size)
	}
	return writePattern(w, 0, size)
}

func (o flipOp) BuildRange(_ context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, _, off, n int64, w io.Writer) error {
	return o.write(w, off, n)
}

// TestOpenRangeChecksTheBytes checks OpenRange serves only bytes its range table vouches
// for: whatever is wrong (an op's range, a stored blob, the table itself), what the caller
// receives is a prefix of the right range ending before the first wrong group, and the read
// fails.
func TestOpenRangeChecksTheBytes(t *testing.T) {
	const G = chunktree.GroupSize
	tests := []struct {
		name   string
		size   int64
		bad    int64 // the wrong byte, -1 for none
		op     *flipOp
		blob   bool // stored as a blob, corrupt at bad once its table is recorded
		table  bool // its table recorded, then a leaf changed
		noBase bool // no table recorded before the first range
	}{
		{name: "right", size: 3*G + 100, bad: -1, op: &flipOp{at: -1}},
		{name: "Ranged op wrong", size: 3*G + 100, bad: 2*G + 5, op: &flipOp{at: 2*G + 5}},
		{name: "Ranged op wrong in the last byte", size: 3*G + 100, bad: 3*G + 99, op: &flipOp{at: 3*G + 99}},
		{name: "Ranged op wrong, one group", size: 1000, bad: 5, op: &flipOp{at: 5}},
		{name: "stored blob corrupt", size: 3*G + 100, bad: G + 1, blob: true},
		{name: "stored blob corrupt, one group", size: 1000, bad: 999, blob: true},
		{name: "table changed", size: 3*G + 100, bad: -1, op: &flipOp{at: -1}, table: true},
		{name: "no table, built wrong", size: 3*G + 100, bad: 7, op: &flipOp{at: 7, whole: true}, noBase: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content := make([]byte, tt.size)
			for i := range content {
				content[i] = patternByte(int64(i))
			}
			st := memstore.New()
			reg := reassemble.NewRegistry()
			var h reassemble.Hash
			if tt.blob {
				h = st.PutBlob(content).ID
			} else {
				if err := reg.RegisterOp(*tt.op); err != nil {
					t.Fatal(err)
				}
				h = putRecipe(t, st, tt.op.ID(), content, json.RawMessage("{}"))
			}
			a := newArchive(t, st, reg)
			if !tt.noBase && tt.size > G {
				hs := chunktree.New(true, false)
				hs.Write(content)
				tb := hs.Table()
				if tt.table {
					tb[1+32*2] ^= 1
				}
				if err := st.AddChunkTable(h, tb); err != nil {
					t.Fatal(err)
				}
			}
			if tt.blob {
				bad := bytes.Clone(content)
				bad[tt.bad] ^= 0xff
				tf, _ := st.CreateBlobTemp()
				tf.Write(bad)
				if err := st.AdoptBlob(tf, reassemble.Digests{ID: h, Size: tt.size}); err != nil {
					t.Fatal(err)
				}
			}
			for _, rg := range [][2]int64{{0, 10}, {G - 1, 2}, {G + 7, G}, {2 * G, 10}, {2*G + 5, 1}, {3 * G, 100}, {0, tt.size}} {
				off, n := rg[0], rg[1]
				if off >= tt.size {
					continue
				}
				end := min(tt.size, off+n)
				// The first group of the range's that is wrong; past end if none.
				wrong := end
				switch {
				case tt.table || tt.noBase:
					wrong = off
				case tt.bad >= 0 && tt.bad/G >= off/G && tt.bad/G <= (end-1)/G:
					wrong = max(off, tt.bad/G*G)
					if tt.size <= G {
						wrong = off
					}
				}
				var got []byte
				r, err := a.OpenRange(context.Background(), h, off, n)
				if err == nil {
					got, err = io.ReadAll(r)
					r.Close()
				}
				if (err != nil) != (wrong < end) {
					t.Errorf("[%d, +%d): error %v, want one: %v", off, n, err, wrong < end)
				}
				if !bytes.Equal(got, content[off:wrong]) {
					t.Errorf("[%d, +%d): received %d bytes, want the %d right ones before group %d", off, n, len(got), wrong-off, wrong/G)
				}
			}
		})
	}
}

// TestBuildAheadScales checks that copies running at once, each building its small inputs
// ahead, keep their total throughput as they grow in number: with one lock and one wakeup for
// the process, each chunk woke every reader and fill waiting.
func TestBuildAheadScales(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	const inputs, size = 64, 96 << 10
	var ins []reassemble.Input
	var segs []reassemble.Segment
	for i := range inputs {
		ins = append(ins, &countInput{b: fill(byte(i), size)})
		segs = append(segs, reassemble.Segment{Input: int64(i), Len: size})
	}
	// 400 copies in all, however many at once, so that both take as long: on a busy machine the
	// best of short samples fell where it was idle, and of long ones could not.
	rate := func(atOnce int) float64 {
		st := memstore.New()
		start := time.Now()
		for range 400 / atOnce {
			var g errgroup.Group
			for range atOnce {
				g.Go(func() error { return reassemble.CopySegments(context.Background(), st, ins, segs, io.Discard) })
			}
			if err := g.Wait(); err != nil {
				t.Fatal(err)
			}
		}
		return 400 / time.Since(start).Seconds()
	}
	rate(400) // the first grows the heap to 2 GiB, mostly the kernel's time
	var ratios []float64
	for range 5 {
		few, many := rate(8), rate(400)
		t.Logf("400 copies at once ran %.0f/s, 8 ran %.0f/s", many, few)
		ratios = append(ratios, many/few)
	}
	slices.Sort(ratios)
	if m := ratios[len(ratios)/2]; m < 0.5 { // 0.2 with one lock, over 1 without
		t.Errorf("400 copies at once ran at %.2f of the rate of 8", m)
	}
}
