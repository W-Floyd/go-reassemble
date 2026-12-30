package reassemble

import (
	"container/heap"
	"fmt"
	"math"
	"slices"
	"testing"
	"time"
)

// Pack's estimate: what is left over the workers, unless a chain of blobs that must run in
// turn takes longer; times measured replace the priors. A running blob's task expects what
// the estimate now thinks.
func TestPackEstimate(t *testing.T) {
	mb30 := int64(priorDiff) // a second's diff by the prior
	secs := func(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }
	for _, tt := range []struct {
		name    string
		class   []packClass
		bytes   []int64
		next    [][]int
		workers int
		learned func(n float64) time.Duration // if set: diffs measured so, from mb30 to 8 mb30
		running time.Duration                 // if set: blob 0 started this long ago
		want    time.Duration
	}{
		{"three diffs in a chain", []packClass{classDiff, classDiff, classDiff}, []int64{mb30, mb30, mb30}, [][]int{{1}, {2}, nil}, 8, nil, 0, 3 * time.Second},
		{"three diffs side by side", []packClass{classDiff, classDiff, classDiff}, []int64{mb30, mb30, mb30}, [][]int{nil, nil, nil}, 8, nil, 0, time.Second},
		{"one worker", []packClass{classDiff, classDiff, classDiff}, []int64{mb30, mb30, mb30}, [][]int{nil, nil, nil}, 1, nil, 0, 3 * time.Second},
		{"skips cost little", []packClass{classSkip, classSkip, classDiff}, []int64{0, 0, mb30}, [][]int{nil, nil, nil}, 1, nil, 0, time.Second + 2*priorSkip},
		{"diffs measured slower", []packClass{classDiff}, []int64{mb30}, [][]int{nil}, 1,
			func(n float64) time.Duration { return secs(2 * n / float64(mb30)) }, 0, 2 * time.Second},
		// Larger diffs take more than their bytes: by the prior's power until measured.
		{"a large whole diff", []packClass{classDiff}, []int64{30 * mb30}, [][]int{nil}, 1, nil, 0, secs(math.Pow(30, priorDiffPower))},
		{"diffs measured to grow faster", []packClass{classDiff}, []int64{30 * mb30}, [][]int{nil}, 1,
			func(n float64) time.Duration { return secs(math.Pow(n/float64(mb30), 1.8)) }, 0, secs(math.Pow(30, 1.8))},
		// Chunks are alike: linear in the target.
		{"a chunked diff", []packClass{classChunk}, []int64{2 * priorChunkBytes}, [][]int{nil}, 1, nil, 0, 2 * priorChunkTime},
		// Predicted a skip, running 10 s (a diff it was not foreseen to be): as long again.
		{"an overrun", []packClass{classSkip}, []int64{0}, [][]int{nil}, 1, nil, 10 * time.Second, 10 * time.Second},
	} {
		e := newPackEstimator(tt.workers, tt.class, tt.bytes, tt.next)
		if tt.learned != nil { // as if a great many such diffs finished
			for i := range 1000 {
				n := float64(mb30) * math.Pow(8, float64(i%8)/7)
				e.fit[0].add(n, tt.learned(n), 1)
			}
		}
		task := &Task{}
		if tt.running > 0 {
			e.started[0], e.tasks[0] = time.Now().Add(-tt.running), task
			e.start = e.started[0]
		}
		got, _ := e.estimate()
		if d := got - tt.want; d < -tt.want/50 || d > tt.want/50 {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
		if tt.running > 0 {
			if d := task.expected - (tt.running + got); d < -time.Second || d > time.Second {
				t.Errorf("%s: its task expects %v, want %v", tt.name, task.expected, tt.running+got)
			}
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

// A rescan's estimate: the work left shared out among -j, or the slowest; what blobs of
// a kind cost is learned from those finished, or running longer than was expected.
func TestRescanEstimate(t *testing.T) {
	const gb = 1e9
	ids := []Hash{{1}, {2}, {3}, {4}}
	refused := func(n int, bytes, seconds float64) (f fit) {
		f.add(bytes, seconds, float64(n))
		f.add(0, 0, float64(n))
		return f
	}
	slow, quick := "zipcrypto-0-0000000%d-1000000000-0000", ""
	for _, tt := range []struct {
		name    string
		sizes   [4]int64
		kinds   [4]string
		jobs    int
		mixes   map[string]mix
		running time.Duration // the first, so far
		want    time.Duration
	}{
		// 20, 10 and 10 s
		{"all decomposed", [4]int64{2 * gb, gb, gb, 1}, [4]string{}, 2,
			map[string]mix{quick: {decompBytes: 1e12, seenBytes: 1e12, decompTook: 10000 * time.Second, rejects: refused(1, 0, 0)}}, 0, 20 * time.Second},
		{"one longer than its share", [4]int64{3 * gb, gb, gb, 1}, [4]string{}, 2,
			map[string]mix{quick: {decompBytes: 1e12, seenBytes: 1e12, decompTook: 10000 * time.Second, rejects: refused(1, 0, 0)}}, 0, 30 * time.Second},
		// The first has 10 of its 60 s left; 60 s more in all.
		{"a slow one part done", [4]int64{6 * gb, 3 * gb, 2 * gb, gb}, [4]string{}, 2,
			map[string]mix{quick: {decompBytes: 1e12, seenBytes: 1e12, decompTook: 10000 * time.Second, rejects: refused(1, 0, 0)}}, 50 * time.Second, 35 * time.Second},
		{"all refused by their heads", [4]int64{2 * gb, gb, gb, 1}, [4]string{}, 4,
			map[string]mix{quick: {seenBytes: 1e15, rejects: refused(1000, gb, 0.001)}}, 0, 2 * time.Millisecond},
		{"one kind read whole to refuse it", [4]int64{gb, gb, gb, gb}, [4]string{slow, slow, quick, quick}, 1,
			map[string]mix{"zipcrypto-0": {seenBytes: 1e15, rejects: refused(9, gb/2, 50)}, quick: {seenBytes: 1e15, rejects: refused(9000, gb, 0.001)}}, 0, 200 * time.Second},
		// The first, 100 s in, will take a tenth more; the rest as long as it has.
		{"none refused yet, the first slow", [4]int64{gb, gb, gb, gb}, [4]string{slow, slow, slow, slow}, 1,
			map[string]mix{"zipcrypto-0": {seenBytes: 1e15, rejects: refused(1, 0, 0)}}, 100 * time.Second, 310 * time.Second},
	} {
		sizes, kinds := map[Hash]int64{}, map[Hash]string{}
		for i, h := range ids {
			sizes[h], kinds[h] = tt.sizes[i], tt.kinds[i]
			if tt.kinds[i] == slow {
				kinds[h] = fmt.Sprintf(slow, i)
			}
		}
		e := newMixEstimator(ids, tt.jobs, sizes, func(h Hash) string { return kinds[h] })
		for c, m := range tt.mixes {
			if e.mixes[c] == nil {
				t.Fatalf("%s: no kind %q", tt.name, c)
			}
			e.mixes[c] = &m
		}
		if tt.running > 0 {
			e.started[ids[0]] = time.Now().Add(-tt.running)
		}
		if got, _ := e.estimate(); got < tt.want*97/100 || got > tt.want*103/100 {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

// The slow blobs left at the end of thousands of quick ones are told by the pace of those that move,
// though the rest only wait for them.
func TestMixEstimatorPace(t *testing.T) {
	const gb = 1e9
	for _, tt := range []struct {
		name    string
		blobs   int
		atOnce  int
		first   float64 // of each, done in its first 2 s; then nothing until its turn
		takes   float64 // seconds each then has
		asked   []int   // when, in seconds
		against []float64
	}{
		{"one", 1, 1, 0.1, 90, []int{20, 50, 80}, []float64{70, 40, 10}},
		{"all at once", 4, 4, 0.1, 90, []int{20, 50, 80}, []float64{70, 40, 10}},
		{"one at a time", 6, 1, 0.1, 20, []int{20, 60, 110}, []float64{100, 60, 10}},
		{"two at a time, nothing done before their turns", 6, 2, 0.001, 20, []int{10, 30, 50}, []float64{50, 30, 10}},
		{"done but for one, too early to tell", 1, 1, 0.5, 90, []int{3}, []float64{0.1}},
	} {
		start := time.Now()
		var ids []Hash
		sizes := map[Hash]int64{}
		for i := range tt.blobs {
			ids = append(ids, Hash{byte(i + 1)})
			sizes[ids[i]] = gb
		}
		e := newMixEstimator(ids, 8, sizes, func(Hash) string { return "" })
		e.mixes[""] = &mix{seenBytes: 1e15, decompBytes: 1e15, decompTook: 1e6 * time.Second} // 1 s for each
		for _, h := range ids {
			e.started[h] = start
		}
		for s := 0; s <= tt.asked[len(tt.asked)-1]; s++ {
			now := start.Add(time.Duration(s) * time.Second)
			shares := map[Hash]float64{}
			for i, h := range ids {
				turn := float64(i/tt.atOnce) * tt.takes
				work := min(max((float64(s)-turn)/tt.takes, 0), 1)
				if work == 1 {
					if !e.done[h] {
						e.end(h)
					}
					continue
				}
				shares[h] = min(float64(s)/2, 1)*tt.first + (1-tt.first)*work
			}
			if s%5 == 0 {
				e.reached(now, shares)
			}
			if k := slices.Index(tt.asked, s); k >= 0 {
				if got, _ := e.estimateAt(now); got.Seconds() < tt.against[k]*0.75 || got.Seconds() > tt.against[k]*1.35 {
					t.Errorf("%s: after %d s, %v left, want %v", tt.name, s, got, tt.against[k])
				}
			}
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
		order []int // and all of them, by two workers
	}{
		{"the largest diff first", []packClass{classDiff, classSkip, classDiff}, []int64{mb30, 0, 30 * mb30}, [][]int{nil, nil, nil}, []int{2, 0, 1}, []int{2, 0, 1}},
		{"a long chain before a longer diff alone", []packClass{classDiff, classDiff, classDiff, classDiff}, []int64{mb30, 3 * mb30, 3 * mb30, 2 * mb30},
			[][]int{{1}, {2}, nil, nil}, []int{0, 3}, []int{0, 3, 1, 2}}, // 0 heads 7 s of diffs, 3 is 2 s
		{"ties by age", []packClass{classSkip, classSkip, classSkip}, []int64{0, 0, 0}, [][]int{nil, nil, nil}, []int{0, 1, 2}, []int{0, 1, 2}},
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
		e.workers = 2
		if got := e.order(waits); !slices.Equal(got, tt.order) {
			t.Errorf("%s: all in order %v, want %v", tt.name, got, tt.order)
		}
	}
}

// peers merges its keys' objects newest first, each once and never the blob itself; name keys
// come before path keys where another object shares one.
func TestPackPeers(t *testing.T) {
	a, b, c, d := Hash{1}, Hash{2}, Hash{3}, Hash{4} // by age
	pk := &packer{age: map[Hash]int{a: 0, b: 1, c: 2, d: 3}, byKey: map[string][]Hash{}, keys: map[Hash][]string{
		a: {"=x1", "x"}, b: {"=x2", "x", "=y", "y"}, c: {"=x2", "x", "=y", "y"}, d: {"=z", "x", "y"},
	}}
	for _, h := range []Hash{a, b, c, d} {
		for _, k := range pk.keys[h] {
			pk.byKey[k] = append(pk.byKey[k], h)
		}
	}
	for h, want := range map[Hash][]Hash{a: {d, c, b}, b: {c}, c: {b}, d: {c, b, a}} {
		if got := slices.Collect(pk.peers(h)); !slices.Equal(got, want) {
			t.Errorf("peers of %x: %x, want %x", h[0], got, want)
		}
		at := pk.atPathOf(h)
		for x := range pk.keys {
			if at(x) != slices.Contains(want, x) {
				t.Errorf("%x at the path of %x: %v", x[0], h[0], at(x))
			}
		}
		for x := range pk.peers(h) { // stopping early
			if x != want[0] {
				t.Errorf("newest peer of %x: %x", h[0], x[0])
			}
			break
		}
	}
}
