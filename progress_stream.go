package reassemble

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// streamProgress logs how far a long pass over one object has got (an ingest of a top
// file, a verify), at the start and every WithProgressEvery: done, a frontier only contiguous
// reads or writes advance, so a peek at a file's end (gzip's trailer) does not count, and
// the end is estimated from the pace since it was armed (after an ingest's hash pass).
type streamProgress struct {
	a       *Archive
	cmd     string
	name    string
	total   int64
	objects *atomic.Int64 // stored so far, if counted

	mu       sync.Mutex
	frontier int64
	far      int64     // the greatest frontier yet: arm starts frontier over, not this
	armedAt  time.Time // zero until armed
	start    time.Time
	task     *Task

	quit, gone chan struct{}
}

// DefaultProgressMin is the least an object must be for its pass to be reported: smaller
// ones end before a first record would be due, and a tree's thousands would only add noise.
const DefaultProgressMin = 64 << 20

// WithProgressMin reports passes over objects of n bytes and more (DefaultProgressMin).
func WithProgressMin(n int64) Option { return func(a *Archive) { a.progressMin = n } }

// startStream starts reporting a pass over an object of total bytes, or returns nil (which
// reports nothing) if it is smaller than WithProgressMin's.
func (a *Archive) startStream(ctx context.Context, cmd, name string, total int64, objects *atomic.Int64) (*streamProgress, context.Context) {
	if total < a.progressMin {
		return nil, ctx
	}
	p := &streamProgress{a: a, cmd: cmd, name: name, total: total, objects: objects, start: time.Now(), quit: make(chan struct{}), gone: make(chan struct{})}
	ctx, p.task = a.withTask(ctx, cmd, name, total)
	p.task.setETA(func() (time.Duration, bool) { return p.eta(), true })
	a.observe(Phase{Op: cmd, Object: name, Total: total, Time: p.start})
	go func() {
		defer close(p.gone)
		t := time.NewTicker(a.reportEvery())
		defer t.Stop()
		for {
			select {
			case <-t.C:
				t.Reset(a.reportEvery())
				p.log()
			case <-p.quit:
				return
			}
		}
	}()
	return p, ctx
}

// arm starts counting from offset 0, and the pace the end is estimated from; again, it
// starts over (an ingest's decomposition, after its hash pass read the object once).
func (p *streamProgress) arm() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.armedAt, p.frontier = time.Now(), 0
	p.mu.Unlock()
}

// reached counts [off, off+n) done if it touches the frontier.
func (p *streamProgress) reached(off, n int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if !p.armedAt.IsZero() && off <= p.frontier {
		p.frontier = max(p.frontier, off+n)
		p.far = max(p.far, p.frontier)
	}
	f := p.frontier
	p.mu.Unlock()
	if p.task != nil {
		p.task.Set(min(f, p.total), 0)
	}
}

func (p *streamProgress) stop() {
	if p == nil {
		return
	}
	close(p.quit)
	<-p.gone
	p.log()
	p.task.End()
}

// worked is how far the pass has got, with the bytes read but not yet worked through by
// tasks under it taken off, and when it was armed.
func (p *streamProgress) worked() (int64, time.Time) {
	p.mu.Lock()
	done, armedAt := min(p.frontier, p.total), p.armedAt
	p.mu.Unlock()
	return max(done-p.a.owed(p.task.id), 0), armedAt
}

// eta is the time left, from the pace since armed; 0 if unknown.
func (p *streamProgress) eta() time.Duration {
	done, armedAt := p.worked()
	return p.etaAt(done, armedAt)
}

func (p *streamProgress) etaAt(done int64, armedAt time.Time) time.Duration {
	// Under a thousandth tells no pace: a container's first header, say, its first file still being worked on.
	if armedAt.IsZero() || done <= p.total/1000 || done >= p.total {
		return 0
	}
	return time.Duration(float64(time.Since(armedAt)) * float64(p.total-done) / float64(done))
}

// furthest is how far into the object any pass has read contiguously.
func (p *streamProgress) furthest() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return min(p.far, p.total)
}

func (p *streamProgress) done() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return min(p.frontier, p.total)
}

func (p *streamProgress) log() {
	done, armedAt := p.worked()
	ev := Progress{Op: p.cmd, Object: p.name, Done: done, Total: p.total, PeakRSS: peakRSS(), RSS: currentRSS(), Native: nativeMemory(), Elapsed: time.Since(p.start), Time: time.Now()}
	if p.objects != nil {
		ev.Objects = p.objects.Load()
	}
	ev.ETA = p.etaAt(done, armedAt)
	p.a.observe(ev)
}

// progressAt reports r's reads to p.
type progressAt struct {
	r io.ReaderAt
	p *streamProgress
}

func (r progressAt) ReadAt(b []byte, off int64) (int, error) {
	n, err := r.r.ReadAt(b, off)
	r.p.reached(off, int64(n))
	return n, err
}

// progressWriter reports what passes through it to p, in order.
type progressWriter struct {
	w   io.Writer
	p   *streamProgress
	off int64
}

func (w *progressWriter) Write(b []byte) (int, error) {
	n, err := w.w.Write(b)
	w.p.reached(w.off, int64(n))
	w.off += int64(n)
	return n, err
}
