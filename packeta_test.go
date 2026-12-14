package reassemble

import (
	"slices"
	"testing"
	"time"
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
		want    time.Duration
	}{
		{"three diffs in a chain", []packClass{classDiff, classDiff, classDiff}, []int64{mb30, mb30, mb30}, [][]int{{1}, {2}, nil}, 8, 0, 3 * time.Second},
		{"three diffs side by side", []packClass{classDiff, classDiff, classDiff}, []int64{mb30, mb30, mb30}, [][]int{nil, nil, nil}, 8, 0, time.Second},
		{"one worker", []packClass{classDiff, classDiff, classDiff}, []int64{mb30, mb30, mb30}, [][]int{nil, nil, nil}, 1, 0, 3 * time.Second},
		{"skips cost little", []packClass{classSkip, classSkip, classDiff}, []int64{0, 0, mb30}, [][]int{nil, nil, nil}, 1, 0, time.Second + 2*priorSkip},
		{"diffs measured slower", []packClass{classDiff}, []int64{mb30}, [][]int{nil}, 1, 2 * time.Second, 2 * time.Second},
	} {
		e := newPackEstimator(tt.workers, tt.class, tt.bytes, tt.next)
		if tt.learned > 0 { // as if a great many such diffs finished
			e.took[classDiff], e.units[classDiff] = 1000*tt.learned, 1000*float64(mb30)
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
