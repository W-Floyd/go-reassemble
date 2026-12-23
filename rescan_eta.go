package reassemble

import (
	"log/slog"
	"strings"
	"sync"
	"time"
)

// A rescan's time left, from what its blobs are expected to cost. Each blob is opened by a
// new analyzer, at a cost by its size, or turned away by all of them, and which it will be is
// unknown until it is read: the estimate learns the mix as blobs finish (the share of bytes
// decomposed, the time a decomposed byte takes, a rejection's by size) from assumptions it
// lets go of quickly. It does so for each kind of blob apart: most are turned away by their
// heads in milliseconds, but an encrypted member may be read whole for each password. Blobs
// run in groups of -j, largest first, each group waiting for its slowest (one batch each): the
// time left is the sum of each group's slowest expected blob, a group in flight counting what
// its blobs have yet to do.
type mixEstimator struct {
	mu      sync.Mutex
	items   []Hash // in the order run
	group   int
	sizes   map[Hash]int64
	class   map[Hash]string
	started map[Hash]time.Time
	done    map[Hash]bool
	opened  map[Hash]bool // reported decomposed
	mixes   map[string]*mix
}

// mix is what blobs of one class have cost.
type mix struct {
	decompBytes, seenBytes float64
	decompTook             time.Duration
	rejects                fit
}

// fit fits seconds, never fewer for more bytes, to sizes by least squares.
type fit struct{ n, x, y, xx, xy float64 }

func (f *fit) add(bytes, seconds, n float64) {
	f.n += n
	f.x += n * bytes
	f.y += n * seconds
	f.xx += n * bytes * bytes
	f.xy += n * bytes * seconds
}

func (f fit) at(bytes float64) float64 {
	slope := 0.0
	if d := f.n*f.xx - f.x*f.x; d > 0 {
		slope = max((f.n*f.xy-f.x*f.y)/d, 0)
	}
	base := (f.y - slope*f.x) / f.n
	if base < 0 { // through the origin
		base, slope = 0, f.xy/f.xx
	}
	return base + slope*bytes
}

// Assumed until measured: a decomposed byte at 50 MB/s, a rejection 20 ms, half of what is
// read decomposed; each counts as mixWeight of what it stands for (bytes for the first and
// last, blobs, of no bytes, for rejections).
const (
	priorDecomp      = 50e6
	priorReject      = 20 * time.Millisecond
	priorShare       = 0.5
	mixWeightBytes   = 256e6
	mixWeightRejects = 8
)

// newMixEstimator estimates items, of the hint kinds kindOf gives.
func newMixEstimator(items []Hash, group int, sizes map[Hash]int64, kindOf func(Hash) string) *mixEstimator {
	e := &mixEstimator{items: items, group: max(group, 1), sizes: sizes, class: map[Hash]string{}, started: map[Hash]time.Time{}, done: map[Hash]bool{}, opened: map[Hash]bool{}, mixes: map[string]*mix{}}
	for _, h := range items {
		c := kindClass(kindOf(h))
		e.class[h] = c
		if e.mixes[c] == nil {
			m := &mix{}
			m.rejects.add(0, priorReject.Seconds(), mixWeightRejects)
			e.mixes[c] = m
		}
	}
	return e
}

// kindClass is a hint kind less what is one object's: "zipcrypto-0" of
// "zipcrypto-0-<crc>-<size>-<time>".
func kindClass(kind string) string {
	if p := strings.SplitN(kind, "-", 3); len(p) == 3 {
		return p[0] + "-" + p[1]
	}
	return kind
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
	m := e.mixes[e.class[h]]
	size := float64(e.sizes[h])
	m.seenBytes += size
	if e.opened[h] {
		m.decompBytes += size
		m.decompTook += d
	} else {
		m.rejects.add(size, d.Seconds(), 1)
	}
}

func (m *mix) share() float64 {
	return (m.decompBytes + priorShare*mixWeightBytes) / (m.seenBytes + mixWeightBytes)
}

// expect is the expected time of a blob of size, by what those before it took.
func (m *mix) expect(size float64) time.Duration {
	perByte := (m.decompTook.Seconds() + mixWeightBytes/priorDecomp) / (m.decompBytes + mixWeightBytes)
	share := m.share()
	return time.Duration((share*size*perByte + (1-share)*m.rejects.at(size)) * float64(time.Second))
}

func (e *mixEstimator) estimate() (time.Duration, []slog.Attr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	// One past its time is known to take that long already: the first of a slow kind tell
	// before any ends.
	mixes := make(map[string]*mix, len(e.mixes))
	for c, m := range e.mixes {
		n := *m
		mixes[c] = &n
	}
	for h, t := range e.started {
		c, size, in := e.class[h], float64(e.sizes[h]), now.Sub(t)
		if in > e.mixes[c].expect(size) {
			mixes[c].seenBytes += size
			mixes[c].rejects.add(size, in.Seconds(), 1)
		}
	}
	var eta time.Duration
	var decomp, seen float64
	for _, m := range e.mixes {
		decomp += m.decompBytes
		seen += m.seenBytes
	}
	for g := 0; g < len(e.items); g += e.group {
		var slowest time.Duration
		for _, h := range e.items[g:min(g+e.group, len(e.items))] {
			if e.done[h] {
				continue
			}
			c := mixes[e.class[h]].expect(float64(e.sizes[h]))
			if t, ok := e.started[h]; ok {
				in := now.Sub(t)
				c = max(c-in, c/10) // overrun: it is not done yet
			}
			slowest = max(slowest, c)
		}
		eta += slowest
	}
	share := (decomp + priorShare*mixWeightBytes) / (seen + mixWeightBytes)
	return eta, []slog.Attr{slog.Float64("decomposed_share", float64(int(share*100))/100)}
}
