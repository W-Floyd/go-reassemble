package reassemble

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// progress logs how far a long pass over blobs has got, at the start and every
// WithProgressEvery, so it can be watched and its end estimated.
type progress struct {
	a    *Archive
	verb string
	unit string // of sizes: "" bytes, or "blobs"; of a pass, "recipes"
	// estimate, if set (estimateBy), gives the time left and fields saying why, in place of
	// the estimate from bytes done. Not under mu, which log holds as observers ask Tasks.
	estimate  atomic.Pointer[estimator]
	byTask    bool          // a blob's own task counts its bytes done; else its tree is weighed (workDone)
	mix       *mixEstimator // a rescan's, which the pass reports outcomes to
	task      *Task
	sizes     map[Hash]int64
	start     time.Time
	n, bytes  int64 // in all
	mu        sync.Mutex
	doneN     int64
	doneBytes int64
	resumed   int64 // of doneBytes, what an earlier pass had done
	inFlight  map[Hash]time.Time
	// reached is how far each in flight has been read from its start without a gap, if
	// reported: a zip's directory, read first from its end, does not count.
	reached map[Hash]int64
	// tasks are in-flight blobs' own tasks (track), and credit the bytes of each counted
	// done from them so far: the pass's Done moves between blobs' ends.
	tasks      map[Hash]*Task
	credit     map[Hash]int64
	quit, gone chan struct{}
	// chunks are the task's, one a blob, and chunkOf which is each one's, until it ends.
	chunks  *chunkMap
	chunkOf map[Hash]int
	places  map[Hash]span // of each blob in the task's object
}

// DefaultProgressEvery is how often long passes log and report their progress
// (WithProgressEvery): often enough to watch, little next to a log's other lines.
const DefaultProgressEvery = 5 * time.Second

// WithProgressEvery sets how often a long pass (pack, signing, aliases, an ingest or verify of
// a large object) logs its progress and reports it as a Progress event (DefaultProgressEvery).
// Tasks and Status are current whenever they are asked.
func WithProgressEvery(d time.Duration) Option {
	return func(a *Archive) { a.SetProgressEvery(d) }
}

// SetProgressEvery changes WithProgressEvery's interval while the archive is in use; a pass
// under way takes it up at its next report.
func (a *Archive) SetProgressEvery(d time.Duration) {
	a.progressEvery.Store(int64(max(d, 100*time.Millisecond)))
}

func (a *Archive) reportEvery() time.Duration { return time.Duration(a.progressEvery.Load()) }

func newProgress(a *Archive, verb string, blobs []Hash, sizes map[Hash]int64) *progress {
	p := newUnitProgress(a, verb, "", blobs, sizes)
	if len(blobs) < 2 { // its own task says more
		return p
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.chunks, p.chunkOf, p.places = newChunkMap(), make(map[Hash]int, len(blobs)), make(map[Hash]span, len(blobs))
	for _, h := range blobs {
		if _, ok := p.chunkOf[h]; !ok {
			at := p.chunks.end
			p.chunkOf[h] = p.chunks.add(sizes[h])
			p.places[h] = span{at, at + sizes[h]}
		}
	}
	p.task.setChunks(p.chunks)
	p.task.setBlobs(0, p.n)
	return p
}

// under is ctx for h's work, under the pass's task.
func (p *progress) under(ctx context.Context, h Hash) context.Context {
	if p == nil {
		return ctx
	}
	at := p.places[h]
	return placeIn(context.WithValue(ctx, taskKey{}, p.task), at.start, at.len())
}

// newCountProgress is newProgress for a pass whose work is about the same for each blob,
// whatever its size, weighed by blob.
func newCountProgress(a *Archive, verb string, blobs []Hash) *progress {
	ones := make(map[Hash]int64, len(blobs))
	for _, h := range blobs {
		ones[h] = 1
	}
	return newUnitProgress(a, verb, "blobs", blobs, ones)
}

func newUnitProgress(a *Archive, verb, unit string, blobs []Hash, sizes map[Hash]int64) *progress {
	var total int64
	for _, h := range blobs {
		total += sizes[h]
	}
	return startProgress(a, verb, unit, int64(len(blobs)), total, sizes)
}

// newPassProgress is progress for a pass over n of unit, each counted by add.
func newPassProgress(a *Archive, verb, unit string, n int64) *progress {
	return startProgress(a, verb, unit, n, n, nil)
}

func startProgress(a *Archive, verb, unit string, n, total int64, sizes map[Hash]int64) *progress {
	p := &progress{a: a, verb: verb, unit: unit, sizes: sizes, start: time.Now(), n: n, bytes: total, inFlight: map[Hash]time.Time{}, reached: map[Hash]int64{}, tasks: map[Hash]*Task{}, credit: map[Hash]int64{}, quit: make(chan struct{}), gone: make(chan struct{})}
	if unit == "" {
		p.task = a.startTask(0, verb, "", p.bytes)
	} else {
		p.task = a.startUnitTask(0, verb, "", unit, p.bytes)
	}
	p.task.setETA(func() (time.Duration, bool) {
		if estimate := p.estimate.Load(); estimate != nil {
			d, _ := (*estimate)()
			return d, true
		}
		return 0, false
	})
	if unit == "" {
		a.logf("%s %d blobs, %s", verb, p.n, mb(p.bytes))
	} else {
		a.logf("%s %d %s", verb, p.n, unit)
	}
	a.observe(Phase{Op: verb, Total: p.bytes, Unit: unit, Time: p.start})
	go func() {
		defer close(p.gone)
		t := time.NewTicker(a.reportEvery())
		defer t.Stop()
		w := stallWatch{after: stallAfter, since: time.Now()}
		for {
			select {
			case <-t.C:
				t.Reset(a.reportEvery())
				p.log()
				w.check(a, verb)
			case <-p.quit:
				return
			}
		}
	}()
	return p
}

// estimator gives the time left and fields saying why.
type estimator func() (time.Duration, []slog.Attr)

// estimateBy has f estimate the time left: the pass is reported on already.
func (p *progress) estimateBy(f estimator) { p.estimate.Store(&f) }

// countByTask has each blob's own task (track) count its bytes done, and the pass's task,
// whenever it is asked for, count what they have.
func (p *progress) countByTask() {
	p.mu.Lock()
	p.byTask = true
	p.mu.Unlock()
	p.task.setRefresh(func() {
		if p.mu.TryLock() { // held by log, whose observers ask Tasks: it has just refreshed it
			p.refresh()
			p.mu.Unlock()
		}
	})
}

// refresh brings the pass's task up to date, and returns the bytes done and, of them, those
// an earlier pass had. mu is held.
func (p *progress) refresh() (done, before int64) {
	p.creditInFlight()
	done, before = p.done(), p.resumed
	if p.byTask {
		for _, t := range p.tasks {
			before += t.startedAt()
		}
	}
	p.task.setFrom(done, before)
	return done, before
}

// stallAfter is how long nothing moves, builds waiting, before a pass logs which wait on
// which, and again each time as long after.
var stallAfter = 5 * time.Minute

type stallWatch struct {
	after time.Duration
	last  [3]int64
	since time.Time
}

// check logs the builds waited for if no task of a's and no build has moved for w.after.
func (w *stallWatch) check(a *Archive, verb string) {
	started, done := a.tasks.moved()
	now := [3]int64{started, done, a.builds.moved()}
	if now != w.last {
		w.last, w.since = now, time.Now()
		return
	}
	if time.Since(w.since) < w.after {
		return
	}
	if bs := a.builds.waiting(); len(bs) > 0 {
		a.logf("%s: nothing has moved for %s; builds waited for: %s", verb, w.after, strings.Join(bs, "; "))
	}
	w.since = time.Now()
}

func (p *progress) begin(h Hash) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.inFlight[h] = time.Now()
	if i, ok := p.chunkOf[h]; ok {
		p.chunks.set(i, ChunkActive)
	}
	p.mu.Unlock()
}

// track takes t, blob h's task, as the measure of how far h has got.
func (p *progress) track(h Hash, t *Task) {
	if p == nil || t == nil {
		return
	}
	p.mu.Lock()
	if _, ok := p.inFlight[h]; ok {
		p.tasks[h] = t
	}
	p.mu.Unlock()
}

// add counts one more of a pass's units done.
func (p *progress) add() {
	p.mu.Lock()
	p.doneN++
	p.doneBytes++
	p.task.Set(p.doneBytes, 0)
	p.mu.Unlock()
}

func (p *progress) end(h Hash) {
	if p == nil {
		return
	}
	p.mu.Lock()
	delete(p.inFlight, h)
	delete(p.reached, h)
	if i, ok := p.chunkOf[h]; ok {
		p.chunks.set(i, ChunkDone)
		delete(p.chunkOf, h)
	}
	if p.byTask {
		p.resumed += p.tasks[h].startedAt()
	}
	delete(p.tasks, h)
	delete(p.credit, h)
	p.doneN++
	p.doneBytes += p.sizes[h]
	p.task.Set(p.done(), 0) // under mu: a refresh meanwhile may count more
	if p.chunks != nil {
		p.task.setBlobs(p.doneN, p.n)
	}
	p.mu.Unlock()
}

// done is the bytes done: of blobs ended, and credited of those in flight. mu is held.
func (p *progress) done() int64 {
	n := p.doneBytes
	for _, c := range p.credit {
		n += c
	}
	return n
}

// creditInFlight credits each blob in flight with what its task tree has got through
// (Archive.workDone), never less than before nor all of it before it ends, and shows that
// on its task. mu is held.
func (p *progress) creditInFlight() {
	if p.byTask {
		for h, t := range p.tasks {
			p.credit[h] = min(t.doneNow(), p.sizes[h])
		}
		return
	}
	tops := make([]*Task, 0, len(p.tasks))
	for _, t := range p.tasks {
		tops = append(tops, t)
	}
	f, shares := p.a.workDone(tops), make(map[Hash]float64, len(p.tasks))
	for h, t := range p.tasks {
		size := p.sizes[h]
		// With nothing in its tree (an analyzer that emits nothing), how far it is read; once
		// there is, not: a decrypting analyzer reads its object at once.
		w := int64(f[t] * float64(size))
		if w == 0 {
			w = p.reached[h]
		}
		c := max(p.credit[h], min(w, heldAt(size)))
		p.credit[h] = c
		if size > 0 {
			shares[h] = float64(c) / float64(size)
		}
		t.raise(c)
	}
	if p.mix != nil {
		p.mix.reached(time.Now(), shares)
	}
}

// readerAt reports the reads of r, blob h's bytes, as how far into h the work has got. A nil
// p reports nothing.
func (p *progress) readerAt(h Hash, r io.ReaderAt) io.ReaderAt {
	if p == nil {
		return r
	}
	return &progressReader{r, p, h}
}

type progressReader struct {
	r io.ReaderAt
	p *progress
	h Hash
}

func (r *progressReader) ReadAt(b []byte, off int64) (int, error) {
	n, err := r.r.ReadAt(b, off)
	r.p.mu.Lock()
	if _, ok := r.p.inFlight[r.h]; ok && off <= r.p.reached[r.h] {
		r.p.reached[r.h] = max(r.p.reached[r.h], off+int64(n))
	}
	r.p.mu.Unlock()
	return n, err
}

func (p *progress) stop() {
	close(p.quit)
	<-p.gone
	p.log()
	p.task.End()
}

// log reports how far the pass has got, estimating the end by bytes without an estimator:
// work grows with its input. Blobs skipped quickly make the
// estimate rough.
func (p *progress) log() {
	p.mu.Lock()
	defer p.mu.Unlock()
	done, before := p.refresh()
	elapsed := time.Since(p.start)
	worked := done - before // by this pass: its rate
	ev := Progress{Op: p.verb, Done: done, Total: p.bytes, Unit: p.unit, BlobsDone: p.doneN, Blobs: p.n, InFlight: len(p.inFlight), PeakRSS: peakRSS(), RSS: currentRSS(), Native: nativeMemory(), Elapsed: elapsed, Time: time.Now()}
	estimate := p.estimate.Load()
	switch {
	case estimate != nil && p.doneN < p.n:
		ev.ETA, ev.Basis = (*estimate)()
	case estimate == nil && worked > 0 && done < p.bytes:
		ev.ETA = time.Duration(float64(elapsed) * float64(p.bytes-done) / float64(worked))
	}
	ev.LargestDone = -1
	if len(p.inFlight) > 0 {
		var big Hash
		for h := range p.inFlight {
			if p.sizes[h] > p.sizes[big] {
				big = h
			}
		}
		ev.Largest, ev.LargestElapsed = p.sizes[big], time.Since(p.inFlight[big])
		// Its work, where its task shows it; else how far it has been read.
		if c, ok := p.credit[big]; ok {
			ev.LargestDone = c
		} else if r, ok := p.reached[big]; ok {
			ev.LargestDone = r
		}
	}
	p.a.observe(ev)
}
