package reassemble

import (
	"log/slog"
	"sync"
	"time"
)

// A rescan's time left, from what its blobs are expected to cost. Each blob is opened by a
// new analyzer, at a cost by its size, or turned away by all of them in milliseconds, and
// which it will be is unknown until it is read: the estimate learns the mix as blobs
// finish (the share of bytes decomposed, the time a decomposed byte takes, a rejection's)
// from assumptions it lets go of quickly. Blobs run in groups of -j, largest first, each
// group waiting for its slowest (one batch each): the time left is the sum of each group's
// slowest expected blob, a group in flight counting what its blobs have yet to do.
type mixEstimator struct {
	mu      sync.Mutex
	items   []Hash // in the order run
	group   int
	sizes   map[Hash]int64
	started map[Hash]time.Time
	done    map[Hash]bool
	opened  map[Hash]bool // reported decomposed

	decompBytes, rejectN, seenBytes float64
	decompTook, rejectTook          time.Duration
}

// Assumed until measured: a decomposed byte at 50 MB/s, a rejection 20 ms, half of what is
// read decomposed; each counts as mixWeight of what it stands for (bytes for the first and
// last, blobs for rejections).
const (
	priorDecomp      = 50e6
	priorReject      = 20 * time.Millisecond
	priorShare       = 0.5
	mixWeightBytes   = 256e6
	mixWeightRejects = 8
)

func newMixEstimator(items []Hash, group int, sizes map[Hash]int64) *mixEstimator {
	return &mixEstimator{items: items, group: max(group, 1), sizes: sizes, started: map[Hash]time.Time{}, done: map[Hash]bool{}, opened: map[Hash]bool{}}
}

func (e *mixEstimator) begin(h Hash) {
	e.mu.Lock()
	e.started[h] = time.Now()
	e.mu.Unlock()
}

// outcome reports whether h was decomposed, before end.
func (e *mixEstimator) outcome(h Hash, decomposed bool) {
	e.mu.Lock()
	e.opened[h] = decomposed
	e.mu.Unlock()
}

func (e *mixEstimator) end(h Hash) {
	e.mu.Lock()
	defer e.mu.Unlock()
	d := time.Since(e.started[h])
	delete(e.started, h)
	e.done[h] = true
	size := float64(e.sizes[h])
	e.seenBytes += size
	if e.opened[h] {
		e.decompBytes += size
		e.decompTook += d
	} else {
		e.rejectN++
		e.rejectTook += d
	}
}

// expect is blob h's expected time, by what the blobs before it took.
func (e *mixEstimator) expect(h Hash) time.Duration {
	share := (e.decompBytes + priorShare*mixWeightBytes) / (e.seenBytes + mixWeightBytes)
	perByte := (e.decompTook.Seconds() + mixWeightBytes/priorDecomp) / (e.decompBytes + mixWeightBytes)
	reject := (e.rejectTook + mixWeightRejects*priorReject) / time.Duration(e.rejectN+mixWeightRejects)
	size := float64(e.sizes[h])
	return time.Duration(share*size*perByte*float64(time.Second)) + time.Duration((1-share)*float64(reject))
}

func (e *mixEstimator) estimate() (time.Duration, []slog.Attr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	var eta time.Duration
	for g := 0; g < len(e.items); g += e.group {
		var slowest time.Duration
		for _, h := range e.items[g:min(g+e.group, len(e.items))] {
			if e.done[h] {
				continue
			}
			c := e.expect(h)
			if t, ok := e.started[h]; ok {
				in := now.Sub(t)
				c = max(c-in, c/10) // overrun: it is not done yet
			}
			slowest = max(slowest, c)
		}
		eta += slowest
	}
	share := (e.decompBytes + priorShare*mixWeightBytes) / (e.seenBytes + mixWeightBytes)
	return eta, []slog.Attr{slog.Float64("decomposed_share", float64(int(share*100))/100)}
}
