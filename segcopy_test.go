package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// buildLog is what was asked of an op.
type buildLog struct {
	mu     sync.Mutex
	whole  int
	ranges [][2]int64
}

func (l *buildLog) take() (whole int, ranges [][2]int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	whole, ranges = l.whole, l.ranges
	l.whole, l.ranges = 0, nil
	return whole, ranges
}

// loggedOp is op by another name and speed, logging its builds.
type loggedOp struct {
	reassemble.Op
	log  *buildLog
	rate float64
}

func (loggedOp) ID() reassemble.OpID          { return reassemble.OpID{Name: "logged", Version: 1} }
func (o loggedOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: o.rate} }
func (o loggedOp) Build(ctx context.Context, env reassemble.Env, p json.RawMessage, in []reassemble.Input, size int64, w io.Writer) error {
	o.log.mu.Lock()
	o.log.whole++
	o.log.mu.Unlock()
	return o.Op.Build(ctx, env, p, in, size, w)
}

type loggedRanged struct{ loggedOp }

func (o loggedRanged) BuildRange(ctx context.Context, env reassemble.Env, p json.RawMessage, in []reassemble.Input, size, off, n int64, w io.Writer) error {
	o.log.mu.Lock()
	o.log.ranges = append(o.log.ranges, [2]int64{off, n})
	o.log.mu.Unlock()
	return o.Op.(reassemble.Ranged).BuildRange(ctx, env, p, in, size, off, n, w)
}

type loggedLayout struct{ loggedRanged }

func (o loggedLayout) Layout(p json.RawMessage, in []reassemble.Input, size int64) ([]reassemble.Segment, error) {
	return o.Op.(reassemble.Layout).Layout(p, in, size)
}

// TestSkipGaps checks which ranges of an input built on demand a splice of it has built, with
// gaps skipped over 1,000 bytes, or over 10,000 within what an op builds, and that its bytes
// are right however it is read.
func TestSkipGaps(t *testing.T) {
	defer reassemble.SetSkipGap(reassemble.SetSkipGap(1000))
	defer reassemble.SetSkipGapOp(reassemble.SetSkipGapOp(10_000))
	const size = 100_000
	var pattern bytes.Buffer
	writePattern(&pattern, 0, size)
	log := &buildLog{}
	ranged := loggedRanged{loggedOp{patternOp{}, log, 1e9}}
	slow := loggedRanged{loggedOp{patternOp{}, log, 1e6}}
	unranged := loggedOp{plainPatternOp{}, log, 1e9}
	layout := loggedLayout{loggedRanged{loggedOp{splice.Op{}, log, 1e9}}}
	ends := [][2]int64{{0, 100}, {99_900, 100}}
	for _, tt := range []struct {
		name   string
		op     reassemble.Op
		of     int64 // of a layout, how much is from a stored blob; rest builds the rest, or it is stored
		rest   reassemble.Op
		cuts   [][2]int64
		ranges [][2]int64 // nil: built whole
	}{
		{"one range", ranged, 0, nil, [][2]int64{{5000, 100}}, [][2]int64{{5000, 100}}},
		{"one range, of most", ranged, 0, nil, [][2]int64{{5000, 60_000}}, nil},
		{"both ends", ranged, 0, nil, ends, ends},
		{"the end first", ranged, 0, nil, [][2]int64{{99_900, 100}, {0, 100}}, ends},
		{"a gap at the threshold", ranged, 0, nil, [][2]int64{{5000, 100}, {15_100, 100}}, [][2]int64{{5000, 10_200}}},
		{"a gap over it", ranged, 0, nil, [][2]int64{{5000, 100}, {15_101, 100}}, [][2]int64{{5000, 100}, {15_101, 100}}},
		{"overlapping", ranged, 0, nil, [][2]int64{{5000, 100}, {5050, 100}, {90_000, 10}, {90_005, 10}}, [][2]int64{{5000, 150}, {90_000, 15}}},
		{"repeated", ranged, 0, nil, [][2]int64{{5000, 100}, {90_000, 10}, {5000, 100}, {90_000, 10}, {5020, 5}}, [][2]int64{{5000, 100}, {90_000, 10}}},
		{"out of order", ranged, 0, nil, [][2]int64{{50_000, 100}, {20_000, 50}, {90_000, 50}, {49_990, 20}, {0, 100}, {20_040, 40}, {50_050, 100}},
			[][2]int64{{0, 100}, {20_000, 80}, {49_990, 160}, {90_000, 50}}},
		{"apart, most of it in all", ranged, 0, nil, [][2]int64{{0, 30_000}, {60_000, 30_000}}, nil},
		{"apart, over most of it", ranged, 0, nil, [][2]int64{{0, 20_000}, {60_000, 20_000}}, [][2]int64{{0, 20_000}, {60_000, 20_000}}},
		{"an op not ranged", unranged, 0, nil, ends, nil},
		{"an op slow to start", slow, 0, nil, ends, nil},
		{"an op slow to start, near", slow, 0, nil, [][2]int64{{5000, 100}, {25_000, 100}}, [][2]int64{{5000, 20_100}}},
		{"stored, a gap at the threshold", layout, 50_000, nil, [][2]int64{{5000, 100}, {6100, 100}}, [][2]int64{{5000, 1200}}},
		{"stored, a gap over it", layout, 50_000, nil, [][2]int64{{5000, 100}, {6101, 100}}, [][2]int64{{5000, 100}, {6101, 100}}},
		{"part of an op's, a gap at the threshold", layout, 50_000, otherPatternOp{}, [][2]int64{{5000, 100}, {15_100, 100}}, [][2]int64{{5000, 10_200}}},
		{"part of an op's, a gap over it", layout, 50_000, otherPatternOp{}, [][2]int64{{5000, 100}, {15_101, 100}}, [][2]int64{{5000, 100}, {15_101, 100}}},
		{"part of a small one's, a gap over that", layout, 98_000, otherPatternOp{}, [][2]int64{{5000, 100}, {7101, 100}}, [][2]int64{{5000, 100}, {7101, 100}}},
		{"part not ranged, a gap less than it", layout, 60_000, flatOp{}, [][2]int64{{5000, 100}, {45_000, 100}}, [][2]int64{{5000, 40_100}}},
		{"part a delta chunk, a gap at the threshold", layout, 60_000, flatOp{}, [][2]int64{{65_000, 100}, {66_100, 100}}, [][2]int64{{65_000, 1200}}},
		{"part a delta chunk, a gap over it", layout, 60_000, flatOp{}, [][2]int64{{65_000, 100}, {66_101, 100}}, [][2]int64{{65_000, 100}, {66_101, 100}}},
		{"part not ranged, a gap over it", layout, 60_000, flatOp{}, ends, ends},
	} {
		for _, ahead := range []int64{0, 256 << 20} {
			t.Run(tt.name, func(t *testing.T) {
				defer reassemble.SetBuildAhead(reassemble.SetBuildAhead(ahead))
				ctx := context.Background()
				st := memstore.New()
				reg := reassemble.NewRegistry()
				for _, op := range []reassemble.Op{tt.op, splice.Op{}, otherPatternOp{}, flatOp{}} {
					if err := reg.RegisterOp(op); err != nil {
						t.Fatal(err)
					}
				}
				content := bytes.Clone(pattern.Bytes())
				params := json.RawMessage("{}")
				var inputs []reassemble.InputSpec
				if _, ok := tt.op.(reassemble.Layout); ok {
					n := size - tt.of
					var rest reassemble.Digests
					if tt.rest == nil {
						rest = putBlob(t, st, content[tt.of:])
					} else {
						var b bytes.Buffer
						if err := tt.rest.Build(ctx, nil, nil, nil, n, &b); err != nil {
							t.Fatal(err)
						}
						copy(content[tt.of:], b.Bytes())
						r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Op: tt.rest.ID().String(), Params: params, Inputs: []reassemble.InputSpec{}}
						if strings.HasPrefix(tt.name, "part a delta chunk") {
							r.Meta = &reassemble.Meta{Analyzer: "delta-chunk"}
						}
						rest = reassemble.Digests{ID: reassemble.DefaultHash.Sum(b.Bytes()), Size: n}
						r.Target = reassemble.TargetOf(rest)
						if _, err := st.PutRecipe(r); err != nil {
							t.Fatal(err)
						}
					}
					inputs = append(inputs, reassemble.RefTo(putBlob(t, st, content[:tt.of]).ID, tt.of), reassemble.RefTo(rest.ID, n))
					segs := [][3]int64{{0, 0, tt.of}, {1, 0, n}}
					params, _ = json.Marshal(map[string]any{"segments": segs})
				}
				base := putRecipe(t, st, tt.op.ID(), content, params, inputs...)
				var want []byte
				var segs [][3]int64
				for _, c := range tt.cuts {
					want = append(want, content[c[0]:c[0]+c[1]]...)
					segs = append(segs, [3]int64{0, c[0], c[1]})
				}
				p, _ := json.Marshal(map[string]any{"segments": segs})
				h := putRecipe(t, st, splice.ID, want, p, reassemble.RefTo(base, size))
				a := newArchive(t, st, reg, reassemble.WithBuildCache(ahead)) // 0: a chunk's part is not shared
				held := reassemble.AheadHeld()

				var got bytes.Buffer
				if err := a.Build(ctx, h, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
					t.Errorf("built %d bytes, want %d the same: %v", got.Len(), len(want), err)
				}
				whole, ranges := log.take()
				if (whole == 1) != (tt.ranges == nil) || whole > 1 || !slices.Equal(ranges, tt.ranges) {
					t.Errorf("build-ahead %d: built whole %d times, ranges %v; want ranges %v", ahead, whole, ranges, tt.ranges)
				}

				got.Reset()
				if err := a.BuildChecked(ctx, h, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
					t.Errorf("checked: built %d bytes, want %d the same: %v", got.Len(), len(want), err)
				}
				if whole, ranges := log.take(); whole != 1 || ranges != nil {
					t.Errorf("checked: built whole %d times, ranges %v; want whole once", whole, ranges)
				}

				for _, off := range []int64{1, int64(len(want)) / 2} {
					got.Reset()
					if err := a.WriteFrom(ctx, h, off, &got); err != nil || !bytes.Equal(got.Bytes(), want[off:]) {
						t.Errorf("in order from %d: %d bytes, want %d the same: %v", off, got.Len(), len(want)-int(off), err)
					}
				}
				log.take()
				if n := reassemble.AheadHeld(); n != held {
					t.Errorf("%d bytes of build-ahead's budget held after, %d before", n, held)
				}
			})
		}
	}
}

// flatOp is otherPatternOp's bytes from an op that is not Ranged.
type flatOp struct{}

func (flatOp) ID() reassemble.OpID                         { return reassemble.OpID{Name: "flat", Version: 1} }
func (flatOp) Estimate() reassemble.Speed                  { return otherPatternOp{}.Estimate() }
func (flatOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (flatOp) Build(ctx context.Context, env reassemble.Env, p json.RawMessage, in []reassemble.Input, size int64, w io.Writer) error {
	return otherPatternOp{}.Build(ctx, env, p, in, size, w)
}

// askedInput counts how often it is asked whether it is stored, and calls asked then.
type askedInput struct {
	sliceInput
	n     *int
	asked func()
}

func (i askedInput) Stored() bool { *i.n++; i.asked(); return false }

// TestCopySegmentsAsksOnce: an input is asked whether it is stored once, not for each segment, and
// none is once the build is cancelled.
func TestCopySegmentsAsksOnce(t *testing.T) {
	for _, tt := range []struct {
		name   string
		cancel bool
		asked  int
		out    string
		err    error
	}{
		{"built", false, 2, "abcdefgh", nil},
		{"cancelled as the first is asked", true, 1, "", context.Canceled},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		n, asked := 0, func() {}
		if tt.cancel {
			asked = cancel
		}
		var out bytes.Buffer
		err := reassemble.CopySegments(ctx, reassemble.New(memstore.New(), reassemble.NewRegistry()), []reassemble.Input{askedInput{sliceInput("abef"), &n, asked}, askedInput{sliceInput("cdgh"), &n, asked}},
			[]reassemble.Segment{{Input: 0, Len: 2}, {Input: 1, Len: 2}, {Input: 0, Off: 2, Len: 2}, {Input: 1, Off: 2, Len: 2}}, &out)
		cancel()
		if n != tt.asked || out.String() != tt.out || !errors.Is(err, tt.err) {
			t.Errorf("%s: asked %d times, wrote %q: %v; want %d, %q: %v", tt.name, n, out.String(), err, tt.asked, tt.out, tt.err)
		}
	}
}
