package reassemble

import (
	"cmp"
	"log/slog"
	"slices"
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
// run -j at a time, the next as soon as one ends: the time left is all the blobs' shared out
// among -j, or the slowest blob's if that is longer, those in flight counting what they have
// yet to do: by what such a blob took, or by the pace of what is under way if that is longer.
// The few slow ones left at the end of thousands of quick ones are told by that alone.
type mixEstimator struct {
	mu      sync.Mutex
	jobs    int
	sizes   map[Hash]int64
	class   map[Hash]string
	waiting map[string]*waiting // by class
	started map[Hash]time.Time
	done    map[Hash]bool
	opened  map[Hash]bool // reported decomposed
	mixes   map[string]*mix
	got     map[Hash]*headway // of those started, once reported
	pace    pace              // of the bytes done of them past paceAfter
	bytes   float64           // those
}

// waiting is the blobs of a class not begun, summed: an estimate that looked at each of millions
// held up their begin and end, which wait for mu, each time a page asked.
type waiting struct {
	n, bytes int64
	largest  []Hash // first, of them and those begun since; begun ones before the first go when looked at
}

// headway is how much of a blob is done, 0 to 1.
type headway struct {
	share float64
	pace  pace // past paceAfter
}

const (
	// paceAfter is how long a blob is under way before how far it gets counts: most are read, and
	// their quick parts done, by then.
	paceAfter = 5 * time.Second
	// paceOver is how far back a pace looks, if that has samples.
	paceOver = 30 * time.Second
)

// pace is how fast something grows, by samples of the last paceOver, from when it began to: before,
// it waited its turn.
type pace []paceSample

type paceSample struct {
	at time.Time
	n  float64
}

func (p *pace) add(now time.Time, n float64) {
	for len(*p) >= 2 && ((*p)[0].n == (*p)[1].n || len(*p) > 2 && now.Sub((*p)[1].at) > paceOver) {
		*p = (*p)[1:]
	}
	*p = append(*p, paceSample{now, n})
}

// perSecond is 0 if it is not known, or nothing moves.
func (p pace) perSecond() float64 {
	if len(p) < 2 {
		return 0
	}
	first, last := p[0], p[len(p)-1]
	if d := last.at.Sub(first.at); d >= time.Second {
		return (last.n - first.n) / d.Seconds()
	}
	return 0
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
	base, slope := f.line()
	return base + slope*bytes
}

func (f fit) line() (base, slope float64) {
	if d := f.n*f.xx - f.x*f.x; d > 0 {
		slope = max((f.n*f.xy-f.x*f.y)/d, 0)
	}
	base = (f.y - slope*f.x) / f.n
	if base < 0 { // through the origin
		base, slope = 0, f.xy/f.xx
	}
	return base, slope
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
func newMixEstimator(items []Hash, jobs int, sizes map[Hash]int64, kindOf func(Hash) string) *mixEstimator {
	e := &mixEstimator{waiting: map[string]*waiting{}, jobs: max(jobs, 1), sizes: sizes, class: map[Hash]string{}, started: map[Hash]time.Time{}, done: map[Hash]bool{}, opened: map[Hash]bool{}, mixes: map[string]*mix{}, got: map[Hash]*headway{}}
	for _, h := range items {
		if _, ok := e.class[h]; ok {
			continue
		}
		c := kindClass(kindOf(h))
		e.class[h] = c
		if e.mixes[c] == nil {
			m := &mix{}
			m.rejects.add(0, priorReject.Seconds(), mixWeightRejects)
			e.mixes[c], e.waiting[c] = m, &waiting{}
		}
		w := e.waiting[c]
		w.n, w.bytes, w.largest = w.n+1, w.bytes+sizes[h], append(w.largest, h)
	}
	for _, w := range e.waiting {
		slices.SortStableFunc(w.largest, func(x, y Hash) int { return cmp.Compare(sizes[y], sizes[x]) })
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

func (e *mixEstimator) begin(h Hash) { e.beginAt(h, time.Now()) }

func (e *mixEstimator) beginAt(h Hash, at time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if w := e.waiting[e.class[h]]; w != nil && !e.begun(h) {
		w.n, w.bytes = w.n-1, w.bytes-e.sizes[h]
	}
	e.started[h] = at
}

// begun is whether h was, and may have ended. mu is held.
func (e *mixEstimator) begun(h Hash) bool {
	_, ok := e.started[h]
	return ok || e.done[h]
}

// reached reports how much of each of shares, 0 to 1, is done at now.
func (e *mixEstimator) reached(now time.Time, shares map[Hash]float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for h, share := range shares {
		t, ok := e.started[h]
		if !ok {
			continue
		}
		g := e.got[h]
		if g == nil {
			g = &headway{}
			e.got[h] = g
		}
		if now.Sub(t) >= paceAfter {
			if len(g.pace) > 0 {
				e.bytes += (share - g.share) * float64(e.sizes[h])
			}
			g.pace.add(now, share)
		}
		g.share = share
	}
	e.pace.add(now, e.bytes)
}

// left is the time those under way past paceAfter have yet to take, 0 if that is not known. One
// that stands still may only wait for the others, so it counts with all of them, at their pace
// together; one that moves takes no less than by its own.
func (e *mixEstimator) left() time.Duration {
	var bytes, slowest float64
	for h, g := range e.got {
		if len(g.pace) == 0 {
			continue
		}
		bytes += (1 - g.share) * float64(e.sizes[h])
		if v := g.pace.perSecond(); v > 0 {
			slowest = max(slowest, (1-g.share)/v)
		}
	}
	if v := e.pace.perSecond(); v > 0 {
		slowest = max(slowest, bytes/v)
	}
	return time.Duration(slowest * float64(time.Second))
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
	if g := e.got[h]; g != nil && len(g.pace) > 0 {
		e.bytes += (1 - g.share) * float64(e.sizes[h])
	}
	delete(e.got, h)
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

// expectAll is the sum of expect for n blobs of bytes in all: it is linear in size.
func (m *mix) expectAll(n, bytes int64) time.Duration {
	base, slope := m.rejects.line()
	share := m.share()
	perByte := (m.decompTook.Seconds() + mixWeightBytes/priorDecomp) / (m.decompBytes + mixWeightBytes)
	return time.Duration((share*float64(bytes)*perByte + (1-share)*(base*float64(n)+slope*float64(bytes))) * float64(time.Second))
}

func (e *mixEstimator) estimate() (time.Duration, []slog.Attr) { return e.estimateAt(time.Now()) }

func (e *mixEstimator) estimateAt(now time.Time) (time.Duration, []slog.Attr) {
	e.mu.Lock()
	defer e.mu.Unlock()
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
	var decomp, seen float64
	for _, m := range e.mixes {
		decomp += m.decompBytes
		seen += m.seenBytes
	}
	var all, slowest time.Duration
	for h, t := range e.started {
		c, in := mixes[e.class[h]].expect(float64(e.sizes[h])), now.Sub(t)
		c = max(c-in, c/10) // overrun: it is not done yet
		all += c
		slowest = max(slowest, c)
	}
	for c, w := range e.waiting {
		for len(w.largest) > 0 && e.begun(w.largest[0]) {
			w.largest = w.largest[1:]
		}
		if len(w.largest) == 0 {
			continue
		}
		all += mixes[c].expectAll(w.n, w.bytes)
		slowest = max(slowest, mixes[c].expect(float64(e.sizes[w.largest[0]])))
	}
	eta := max(all/time.Duration(e.jobs), slowest, e.left())
	share := (decomp + priorShare*mixWeightBytes) / (seen + mixWeightBytes)
	return eta, []slog.Attr{slog.Float64("decomposed_share", float64(int(share*100))/100)}
}
