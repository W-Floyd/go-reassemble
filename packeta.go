package reassemble

import (
	"bytes"
	"log/slog"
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
	classDiff                    // encoded: cost by bytes diffed
)

// Rates assumed until blobs of a class finish, from the EU trial (40 cores): a skip 2 ms,
// a screen 50 ms, a diff 30 MB/s of target and base. The assumption counts as priorWeight
// skips or screens, or priorDiffBytes of diffs (a few map databases' pairs), against what is
// measured.
const (
	priorSkip      = 2 * time.Millisecond
	priorScreen    = 50 * time.Millisecond
	priorDiff      = 30e6 // bytes a second
	priorWeight    = 8
	priorDiffBytes = 1e9
)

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

	// measured: time, and blobs or bytes, of each class finished
	took  [3]time.Duration
	units [3]float64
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
		peers = pk.peers(h)
		peers = peers[:min(len(peers), deltaCandidates)]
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
	tsig, err := a.signature(h)
	if err != nil || tsig == nil {
		return classDiff, size + sizeOf(cands[0]), cands[:1]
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
	return classDiff, size + sizeOf(best), kept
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
		if class[j] != classDiff || len(bases[j]) == 0 {
			continue
		}
		all := true
		for _, c := range bases[j] {
			i, ok := idx[c]
			if !ok || i >= j || class[i] != classDiff || !slices.Contains(bases[i], blobs[j]) {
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
		started: make([]time.Time, len(class)), done: make([]bool, len(class))}
}

func (e *packEstimator) begin(i int) {
	e.mu.Lock()
	e.started[i] = time.Now()
	e.mu.Unlock()
}

func (e *packEstimator) end(i int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	d := time.Since(e.started[i])
	e.done[i], e.started[i] = true, time.Time{}
	e.busy += d
	c := e.class[i]
	e.took[c] += d
	if c == classDiff {
		e.units[c] += float64(e.bytes[i])
	} else {
		e.units[c]++
	}
}

// cost is how long blob i is expected to take, from what each class has taken so far,
// weighed against the priors.
func (e *packEstimator) cost(i int) time.Duration {
	c := e.class[i]
	switch c {
	case classDiff:
		perByte := (e.took[c].Seconds() + priorDiffBytes/priorDiff) / (e.units[c] + priorDiffBytes)
		return time.Duration(perByte * float64(e.bytes[i]) * float64(time.Second))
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
		}
		left[i] = c
		total += c
		if e.class[i] == classDiff {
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

// expected is blob i's expected time, for its task.
func (e *packEstimator) expected(i int) time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cost(i)
}
