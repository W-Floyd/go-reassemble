package reassemble

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// streamProgress logs how far a long pass over one object has got (an ingest of a top
// file, a verify), at the start and every progressEvery: done, a frontier only contiguous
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
	armedAt  time.Time // zero until armed
	start    time.Time

	quit, gone chan struct{}
}

// progressMin is the least an object must be for its pass to be reported: smaller ones end
// before a first record would be due, and a tree's thousands would only add noise.
const progressMin = 64 << 20

// startStream starts reporting a pass over an object of total bytes, or returns nil (which
// reports nothing) if it is smaller than progressMin.
func (a *Archive) startStream(cmd, name string, total int64, objects *atomic.Int64) *streamProgress {
	if total < progressMin {
		return nil
	}
	p := &streamProgress{a: a, cmd: cmd, name: name, total: total, objects: objects, start: time.Now(), quit: make(chan struct{}), gone: make(chan struct{})}
	a.log.Info("phase", "cmd", cmd, "object", name, "total", total)
	go func() {
		defer close(p.gone)
		t := time.NewTicker(progressEvery)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				p.log()
			case <-p.quit:
				return
			}
		}
	}()
	return p
}

// arm starts the pace the end is estimated from.
func (p *streamProgress) arm() {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.armedAt.IsZero() {
		p.armedAt, p.frontier = time.Now(), 0
	}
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
	}
	p.mu.Unlock()
}

func (p *streamProgress) stop() {
	if p == nil {
		return
	}
	close(p.quit)
	<-p.gone
	p.log()
}

func (p *streamProgress) log() {
	p.mu.Lock()
	done, armedAt := min(p.frontier, p.total), p.armedAt
	p.mu.Unlock()
	attrs := []slog.Attr{
		slog.String("cmd", p.cmd), slog.String("object", p.name),
		slog.Int64("done", done), slog.Int64("total", p.total),
		slog.Int64("elapsed_s", int64(time.Since(p.start).Seconds())),
	}
	if p.total > 0 {
		attrs = append(attrs, slog.Int64("pct", done*100/p.total))
	}
	if p.objects != nil {
		attrs = append(attrs, slog.Int64("objects", p.objects.Load()))
	}
	if rss := peakRSS(); rss > 0 {
		attrs = append(attrs, slog.Int64("peak_rss", rss))
	}
	if !armedAt.IsZero() && done > 0 && done < p.total {
		attrs = append(attrs, slog.Int64("eta_s", int64(time.Since(armedAt).Seconds()*float64(p.total-done)/float64(done))))
	}
	p.a.log.LogAttrs(context.Background(), slog.LevelInfo, "progress", attrs...)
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
