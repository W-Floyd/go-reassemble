package reassemble

import (
	"bytes"
	"container/heap"
	"log/slog"
	"math"
	"slices"
	"sync"
	"time"
)

// Pack's time left, estimated from what each blob will cost rather than from bytes done:
// a blob already tried against the same bases, or with none, costs a millisecond; one its
// bases' signatures screen out, tens; a full diff, seconds per hundred MB. Bytes done
// raced ahead through the cheap ones, then the diffs, a few at a time at the end of a
// chain of blobs at one path, took ten times what it said.
type packClass uint8

const (
	classSkip   packClass = iota // tried against the same bases, or none to try
	classScreen                  // bases all too dissimilar by signature
	classDiff                    // encoded whole: cost by bytes of target and base
	classChunk                   // encoded in chunks (chunkable): cost by bytes of target
)

func (c packClass) diffs() bool { return c == classDiff || c == classChunk }

// Costs assumed until blobs of a class finish, from the EU trial (40 cores): a skip 2 ms, a
// screen 50 ms, a whole diff of 30 MB of target and base 1 s. The assumption counts as
// priorWeight skips or screens against what is measured. A diff's time grows faster than its
// bytes (suffix sort, match search): a whole diff's is fitted as a power of its bytes,
// priorDiffPower until finished diffs say otherwise. A chunked diff's chunks are alike, so its
// time is about linear in its target, anchored at a live pack's (2026-12-21) largest: 427.5 MB
// in 686 s.
const (
	priorSkip       = 2 * time.Millisecond
	priorScreen     = 50 * time.Millisecond
	priorDiff       = 30e6 // bytes a second, for a diff of this many bytes
	priorDiffPower  = 1.3
	priorChunkBytes = 427.5e6
	priorChunkTime  = 686 * time.Second
	priorWeight     = 8
)

// reportDiff is the size from which pack logs a diff's time against what it expected, to
// check the model against live runs.
const reportDiff = 64 << 20

type packEstimator struct {
	mu      sync.Mutex
	start   time.Time
	workers int
	class   []packClass
	bytes   []int64 // a diff's target and base
	next    [][]int // the schedule's edges, older to newer
	started []time.Time
	done    []bool
	busy    time.Duration // finished blobs' time

	// measured: time, and blobs, of skips and screens finished; diffs' times by their bytes
	took  [2]time.Duration
	units [2]float64
	fit   [2]powerFit // classDiff's, classChunk's
	tasks []*Task     // running blobs', to revise what they expect
	first []time.Duration
}

// powerFit fits a diff's time to its bytes as t = a·n^k, least squares in log-log space over
// finished diffs, drawn toward a prior: an anchor observation, and k0 with a penalty.
type powerFit struct {
	k0                 float64
	s0, s1, s2, t0, t1 float64 // weighted sums of 1, x, x², y, xy; x = ln n, y = ln seconds
}

// fitLambda is the prior k's weight: as priorWeight diffs an e-fold of bytes from the rest.
const fitLambda = priorWeight

func newPowerFit(k0, n float64, t time.Duration) powerFit {
	f := powerFit{k0: k0}
	f.add(n, t, 2)
	return f
}

func (f *powerFit) add(n float64, t time.Duration, w float64) {
	x, y := math.Log(max(n, 1)), math.Log(max(t.Seconds(), 1e-3))
	f.s0, f.s1, f.s2, f.t0, f.t1 = f.s0+w, f.s1+w*x, f.s2+w*x*x, f.t0+w*y, f.t1+w*x*y
}

// at is the fitted time for n bytes; k stays within [1, 2].
func (f *powerFit) at(n float64) time.Duration {
	det := f.s0*(f.s2+fitLambda) - f.s1*f.s1
	k := (f.s0*(f.t1+fitLambda*f.k0) - f.s1*f.t0) / det
	k = min(max(k, 1), 2)
	b := (f.t0 - k*f.s1) / f.s0
	return time.Duration(math.Exp(b+k*math.Log(max(n, 1))) * float64(time.Second))
}

// predict classes blob h as pack.blob would treat it, from what pack holds in memory, the
// tried keys and stored signatures: an estimate only, never what pack acts on.
func (pk *packer) predict(h Hash, size int64) (packClass, int64, []Hash) {
	a := pk.a
	if size == 0 || size > maxDeltaInput {
		return classSkip, 0, nil
	}
	if rs, err := a.store.Recipes(h); err != nil || len(rs) > 0 {
		return classSkip, 0, nil
	}
	var peers []Hash
	if size < screenMin { // as pack.blob: the path only for what content search cannot see
		for x := range pk.peers(h) {
			if peers = append(peers, x); len(peers) == deltaCandidates {
				break
			}
		}
	}
	cands := slices.Concat(peers, pk.similar[h])
	slices.SortFunc(cands, func(x, y Hash) int { return bytes.Compare(x[:], y[:]) })
	cands = slices.Compact(cands)
	if len(cands) == 0 {
		return classSkip, 0, nil
	}
	if tried, err := a.store.Tried(h, triedDelta); err == nil && slices.Contains(tried, deltaKey(a.reg.Differ().Op(), cands)) {
		return classSkip, 0, nil
	}
	sizeOf := func(c Hash) int64 {
		n, err := a.Size(c)
		if err != nil {
			return size
		}
		return n
	}
	if size < screenMin { // encoded against every candidate
		var n int64
		for _, c := range cands {
			n += size + sizeOf(c)
		}
		return classDiff, n, cands
	}
	// One base: in chunks as chunkable would, but for whether its base reads in ranges.
	one := func(base Hash) (packClass, int64) {
		if _, ok := a.reg.Op(spliceOp); ok && pk.set.chunkMin > 0 && size >= 2*deltaChunk && size >= pk.set.chunkMin {
			return classChunk, size
		}
		return classDiff, size + sizeOf(base)
	}
	tsig, err := a.signature(h)
	if err != nil || tsig == nil {
		c, n := one(cands[0])
		return c, n, cands[:1]
	}
	isPeer := map[Hash]bool{}
	for _, c := range peers {
		isPeer[c] = true
	}
	var kept []Hash
	best, bestSim := Hash{}, -1.0
	for _, c := range cands {
		s, err := a.signature(c)
		if err != nil || s == nil {
			continue
		}
		sim := tsig.Similarity(s)
		if isPeer[c] && sim == 0 || !isPeer[c] && sim < contentSimilar {
			continue
		}
		kept = append(kept, c)
		if sim > bestSim {
			best, bestSim = c, sim
		}
	}
	if bestSim < 0 {
		return classScreen, 0, nil
	}
	c, n := one(best)
	return c, n, kept
}

// settle reclasses as skips the diffs whose every base is an older blob predicted to diff
// against them: the older one goes first (the schedule's order), becomes a delta of it,
// and then needs its blob, which rules it out as a base. Two releases' files at one path
// are such a pair: one diff, not two.
func settle(blobs []Hash, class []packClass, bytes []int64, bases [][]Hash) {
	idx := make(map[Hash]int, len(blobs))
	for i, h := range blobs {
		idx[h] = i
	}
	for j := range blobs {
		if !class[j].diffs() || len(bases[j]) == 0 {
			continue
		}
		all := true
		for _, c := range bases[j] {
			i, ok := idx[c]
			if !ok || i >= j || !class[i].diffs() || !slices.Contains(bases[i], blobs[j]) {
				all = false
				break
			}
		}
		if all {
			class[j], bytes[j] = classSkip, 0
		}
	}
}

func newPackEstimator(workers int, class []packClass, bytes []int64, next [][]int) *packEstimator {
	return &packEstimator{start: time.Now(), workers: max(workers, 1), class: class, bytes: bytes, next: next,
		started: make([]time.Time, len(class)), done: make([]bool, len(class)),
		tasks: make([]*Task, len(class)), first: make([]time.Duration, len(class)),
		fit: [2]powerFit{newPowerFit(priorDiffPower, priorDiff, time.Second), newPowerFit(1, priorChunkBytes, priorChunkTime)}}
}

// begin starts blob i, its task t expecting what it costs; estimate revises that.
func (e *packEstimator) begin(i int, t *Task) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.started[i], e.tasks[i], e.first[i] = time.Now(), t, e.cost(i)
	t.Expect(e.first[i])
}

// end finishes blob i, returning what it was first expected to take, and took.
func (e *packEstimator) end(i int) (expected, took time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	d := time.Since(e.started[i])
	e.done[i], e.started[i], e.tasks[i] = true, time.Time{}, nil
	e.busy += d
	if c := e.class[i]; c.diffs() {
		e.fit[c-classDiff].add(float64(e.bytes[i]), d, 1)
	} else {
		e.took[c] += d
		e.units[c]++
	}
	return e.first[i], d
}

// wholeDiff is what a whole diff of n bytes of target and base is expected to take.
func (e *packEstimator) wholeDiff(n int64) time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.fit[0].at(float64(n))
}

// cost is how long blob i is expected to take, from what its class has taken so far, weighed
// against the priors.
func (e *packEstimator) cost(i int) time.Duration {
	c := e.class[i]
	switch c {
	case classDiff, classChunk:
		return e.fit[c-classDiff].at(float64(e.bytes[i]))
	case classScreen:
		return (e.took[c] + priorWeight*priorScreen) / time.Duration(e.units[c]+priorWeight)
	}
	return (e.took[c] + priorWeight*priorSkip) / time.Duration(e.units[c]+priorWeight)
}

// estimate is the time left: what is left of every blob's cost, over the workers busy on
// average, unless the longest chain of blobs that must run one after another takes longer.
func (e *packEstimator) estimate() (time.Duration, []slog.Attr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	n := len(e.class)
	left := make([]time.Duration, n)
	var total time.Duration
	var pendingDiff int64
	busy := e.busy
	for i := range n {
		if e.done[i] {
			continue
		}
		c := e.cost(i)
		if !e.started[i].IsZero() {
			in := now.Sub(e.started[i])
			busy += in
			if in < c {
				c -= in
			} else {
				// Overrun, as a diff predicted cheap: as long again as it has run, the best
				// guess at a task's time left knowing only how long it has taken.
				c = in
			}
			// Its task, shown against what it expects, expects what is now thought.
			e.tasks[i].Expect(in + c)
		}
		left[i] = c
		total += c
		if e.class[i].diffs() {
			pendingDiff += e.bytes[i]
		}
	}
	parallel := float64(e.workers) // until a second's work says otherwise
	if el := now.Sub(e.start); el > time.Second {
		parallel = min(max(busy.Seconds()/el.Seconds(), 1), float64(e.workers))
	}
	var critical time.Duration
	for _, c := range e.chainsOf(left) {
		critical = max(critical, c)
	}
	eta := max(time.Duration(float64(total)/parallel), critical)
	return eta, []slog.Attr{
		slog.Int64("pending_diff_bytes", pendingDiff),
		slog.Int64("critical_s", int64(critical.Seconds())),
		slog.Float64("parallel", float64(int(parallel*10))/10),
	}
}

// chainsOf is, for each blob not done, left[i] and the longest chain of blobs that wait on it.
func (e *packEstimator) chainsOf(left []time.Duration) []time.Duration {
	chain := make([]time.Duration, len(left))
	for i := len(left) - 1; i >= 0; i-- { // edges run from lower to higher index
		if e.done[i] {
			continue
		}
		var after time.Duration
		for _, j := range e.next[i] {
			after = max(after, chain[j])
		}
		chain[i] = left[i] + after
	}
	return chain
}

// chains is each blob's expected cost with the longest chain that waits on it: what to start
// first, so that pack does not end on one long diff with the other workers idle.
func (e *packEstimator) chains() []time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	left := make([]time.Duration, len(e.class))
	for i := range left {
		left[i] = e.cost(i)
	}
	return e.chainsOf(left)
}

// order is the one the blobs should start in, each taking what it is expected to. waits is how
// many each waits for.
func (e *packEstimator) order(waits []int) []int {
	ready := &readyQueue{chain: e.chains()}
	e.mu.Lock()
	defer e.mu.Unlock()
	waits = slices.Clone(waits)
	for i, w := range waits {
		if w == 0 {
			heap.Push(ready, i)
		}
	}
	// What runs, the soonest to end first: as a queue whose chains are the ends, less than 0.
	running := &readyQueue{chain: make([]time.Duration, len(waits))}
	out := make([]int, 0, len(waits))
	var now time.Duration
	for ready.Len() > 0 || running.Len() > 0 {
		for ready.Len() > 0 && running.Len() < e.workers {
			i := heap.Pop(ready).(int)
			running.chain[i] = -(now + e.cost(i))
			heap.Push(running, i)
			out = append(out, i)
		}
		i := heap.Pop(running).(int)
		now = -running.chain[i]
		for _, j := range e.next[i] {
			if waits[j]--; waits[j] == 0 {
				heap.Push(ready, j)
			}
		}
	}
	return out
}

// readyQueue holds the blobs ready to run, the longest chain first, then the oldest.
type readyQueue struct {
	chain []time.Duration
	q     []int
}

func (r *readyQueue) Len() int { return len(r.q) }
func (r *readyQueue) Less(a, b int) bool {
	x, y := r.q[a], r.q[b]
	if r.chain[x] != r.chain[y] {
		return r.chain[x] > r.chain[y]
	}
	return x < y
}
func (r *readyQueue) Swap(a, b int) { r.q[a], r.q[b] = r.q[b], r.q[a] }
func (r *readyQueue) Push(x any)    { r.q = append(r.q, x.(int)) }
func (r *readyQueue) Pop() any {
	x := r.q[len(r.q)-1]
	r.q = r.q[:len(r.q)-1]
	return x
}
