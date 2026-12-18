package reassemble

import (
	"container/heap"
	"slices"
	"testing"
	"time"

	"github.com/W-Floyd/go-reassemble/internal/minhash"
)

// Pack's estimate: what is left over the workers, unless a chain of blobs that must run in
// turn takes longer; rates measured replace the priors.
func TestPackEstimate(t *testing.T) {
	mb30 := int64(priorDiff) // a second's diff at the prior rate
	for _, tt := range []struct {
		name    string
		class   []packClass
		bytes   []int64
		next    [][]int
		workers int
		learned time.Duration // if set: diffs measured at this a second's prior bytes
		running time.Duration // if set: blob 0 started this long ago
		want    time.Duration
	}{
		{"three diffs in a chain", []packClass{classDiff, classDiff, classDiff}, []int64{mb30, mb30, mb30}, [][]int{{1}, {2}, nil}, 8, 0, 0, 3 * time.Second},
		{"three diffs side by side", []packClass{classDiff, classDiff, classDiff}, []int64{mb30, mb30, mb30}, [][]int{nil, nil, nil}, 8, 0, 0, time.Second},
		{"one worker", []packClass{classDiff, classDiff, classDiff}, []int64{mb30, mb30, mb30}, [][]int{nil, nil, nil}, 1, 0, 0, 3 * time.Second},
		{"skips cost little", []packClass{classSkip, classSkip, classDiff}, []int64{0, 0, mb30}, [][]int{nil, nil, nil}, 1, 0, 0, time.Second + 2*priorSkip},
		{"diffs measured slower", []packClass{classDiff}, []int64{mb30}, [][]int{nil}, 1, 2 * time.Second, 0, 2 * time.Second},
		// Predicted a skip, running 10 s (a diff it was not foreseen to be): as long again.
		{"an overrun", []packClass{classSkip}, []int64{0}, [][]int{nil}, 1, 0, 10 * time.Second, 10 * time.Second},
	} {
		e := newPackEstimator(tt.workers, tt.class, tt.bytes, tt.next)
		if tt.learned > 0 { // as if a great many such diffs finished
			e.took[classDiff], e.units[classDiff] = 1000*tt.learned, 1000*float64(mb30)
		}
		if tt.running > 0 {
			e.started[0] = time.Now().Add(-tt.running)
			e.start = e.started[0]
		}
		got, _ := e.estimate()
		if d := got - tt.want; d < -tt.want/50 || d > tt.want/50 {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

// Two blobs predicted to diff against each other: the older goes first and becomes the
// delta, so the newer is left a skip; a newer one with a base of its own stays a diff.
func TestPackSettle(t *testing.T) {
	a, b, c := Hash{1}, Hash{2}, Hash{3}
	blobs := []Hash{a, b, c}
	class := []packClass{classDiff, classDiff, classDiff}
	bytes := []int64{10, 10, 10}
	bases := [][]Hash{{b}, {a}, {a, b}} // c also has b, which is not predicted to diff against c
	settle(blobs, class, bytes, bases)
	if want := []packClass{classDiff, classSkip, classDiff}; !slices.Equal(class, want) {
		t.Errorf("classes %v, want %v", class, want)
	}
}

// A rescan's estimate: groups of -j run in turn, each as long as its slowest; the mix of
// decomposed and rejected blobs is learned from those finished.
func TestRescanEstimate(t *testing.T) {
	gb := func(n int64) int64 { return n * 1e9 }
	a, b, c, d := Hash{1}, Hash{2}, Hash{3}, Hash{4}
	sizes := map[Hash]int64{a: gb(2), b: gb(1), c: gb(1), d: 1}
	e := newMixEstimator([]Hash{a, b, c, d}, 2, sizes)
	// Learned: every byte so far decomposed, at 100 MB/s; rejections take nothing.
	e.decompBytes, e.seenBytes, e.decompTook = 1e12, 1e12, 10000*time.Second
	got, _ := e.estimate()
	// groups {a, b}: a's 2 GB, ~20 s; {c, d}: c's 1 GB, ~10 s
	if want := 30 * time.Second; got < want*98/100 || got > want*102/100 {
		t.Errorf("all decomposed: %v, want %v", got, want)
	}
	e = newMixEstimator([]Hash{a, b, c, d}, 4, sizes)
	e.seenBytes, e.rejectN, e.rejectTook = 1e12, 1000, 1000*time.Millisecond // nothing decomposed, 1 ms each
	if got, _ := e.estimate(); got > 50*time.Millisecond {
		t.Errorf("nothing decomposed: %v, want about a millisecond", got)
	}
}

// Blobs at one path are ordered unless both have signatures sharing nothing.
func TestMayPair(t *testing.T) {
	var a, b minhash.Sigs
	for i := range a.W64 {
		a.W64[i], b.W64[i] = uint64(i), uint64(i+1000)
	}
	a.W32, b.W32 = a.W64, b.W64
	for _, tt := range []struct {
		name string
		x, y *minhash.Sigs
		want bool
	}{
		{"alike", &a, &a, true},
		{"nothing shared", &a, &b, false},
		{"one unsigned (too small to screen)", &a, nil, true},
	} {
		if got := mayPair(tt.x, tt.y); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

// Ready blobs run the longest chain first, then the oldest: pack must not end on one long
// diff it could have started at once, with the other workers idle.
func TestPackOrder(t *testing.T) {
	mb30 := int64(priorDiff)
	for _, tt := range []struct {
		name  string
		class []packClass
		bytes []int64
		next  [][]int
		want  []int // the order the blobs ready at the start run in
	}{
		{"the largest diff first", []packClass{classDiff, classSkip, classDiff}, []int64{mb30, 0, 30 * mb30}, [][]int{nil, nil, nil}, []int{2, 0, 1}},
		{"a long chain before a longer diff alone", []packClass{classDiff, classDiff, classDiff, classDiff}, []int64{mb30, 3 * mb30, 3 * mb30, 2 * mb30},
			[][]int{{1}, {2}, nil, nil}, []int{0, 3}}, // 0 heads 7 s of diffs, 3 is 2 s
		{"ties by age", []packClass{classSkip, classSkip, classSkip}, []int64{0, 0, 0}, [][]int{nil, nil, nil}, []int{0, 1, 2}},
	} {
		e := newPackEstimator(1, tt.class, tt.bytes, tt.next)
		r := &readyQueue{chain: e.chains()}
		waits := make([]int, len(tt.class))
		for _, ns := range tt.next {
			for _, j := range ns {
				waits[j]++
			}
		}
		for i, w := range waits {
			if w == 0 {
				heap.Push(r, i)
			}
		}
		var got []int
		for r.Len() > 0 {
			got = append(got, heap.Pop(r).(int))
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}
