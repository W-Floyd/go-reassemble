package reassemble

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"time"
)

// progress logs how far a long pass over blobs has got, at the start and every
// progressEvery, so it can be watched and its end estimated.
type progress struct {
	a    *Archive
	verb string
	// estimate, if set, gives the time left and fields saying why, in place of the
	// estimate from bytes done
	estimate   func() (time.Duration, []slog.Attr)
	mix        *mixEstimator // a rescan's, which the pass reports outcomes to
	task       *Task
	sizes      map[Hash]int64
	start      time.Time
	n, bytes   int64 // in all
	mu         sync.Mutex
	doneN      int64
	doneBytes  int64
	inFlight   map[Hash]time.Time
	reached    map[Hash]int64 // the furthest offset read of each in flight, if reported
	quit, gone chan struct{}
}

const progressEvery = 30 * time.Second

func newProgress(a *Archive, verb string, blobs []Hash, sizes map[Hash]int64) *progress {
	p := &progress{a: a, verb: verb, sizes: sizes, start: time.Now(), n: int64(len(blobs)), inFlight: map[Hash]time.Time{}, reached: map[Hash]int64{}, quit: make(chan struct{}), gone: make(chan struct{})}
	for _, h := range blobs {
		p.bytes += sizes[h]
	}
	p.task = a.startTask(0, verb, "", p.bytes)
	p.task.eta = func() (time.Duration, bool) {
		if p.estimate != nil {
			d, _ := p.estimate()
			return d, true
		}
		return 0, false
	}
	a.logf("%s %d blobs, %s", verb, p.n, mb(p.bytes))
	a.observe(Phase{Op: verb, Total: p.bytes, Time: p.start})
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

func (p *progress) begin(h Hash) {
	p.mu.Lock()
	p.inFlight[h] = time.Now()
	p.mu.Unlock()
}

func (p *progress) end(h Hash) {
	p.mu.Lock()
	delete(p.inFlight, h)
	delete(p.reached, h)
	p.doneN++
	p.doneBytes += p.sizes[h]
	done := p.doneBytes
	p.mu.Unlock()
	p.task.Set(done, 0)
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
	if _, ok := r.p.inFlight[r.h]; ok {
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

// log estimates the end by bytes: work grows with its input. Blobs skipped quickly make the
// estimate rough.
func (p *progress) log() {
	p.mu.Lock()
	defer p.mu.Unlock()
	elapsed := time.Since(p.start)
	ev := Progress{Op: p.verb, Done: p.doneBytes, Total: p.bytes, BlobsDone: p.doneN, Blobs: p.n, InFlight: len(p.inFlight), PeakRSS: peakRSS(), Elapsed: elapsed, Time: time.Now()}
	var why []slog.Attr
	switch {
	case p.estimate != nil && p.doneN < p.n:
		ev.ETA, why = p.estimate()
	case p.estimate == nil && p.doneBytes > 0 && p.doneBytes < p.bytes:
		ev.ETA = time.Duration(float64(elapsed) * float64(p.bytes-p.doneBytes) / float64(p.doneBytes))
	}
	p.a.observe(ev)
	attrs := []slog.Attr{
		slog.String("cmd", p.verb),
		slog.Int64("done", p.doneBytes), slog.Int64("total", p.bytes),
		slog.Int64("blobs_done", p.doneN), slog.Int64("blobs", p.n),
		slog.Int64("elapsed_s", int64(elapsed.Seconds())),
	}
	if p.bytes > 0 {
		attrs = append(attrs, slog.Int64("pct", p.doneBytes*100/p.bytes))
	}
	if len(p.inFlight) > 0 {
		var big Hash
		for h := range p.inFlight {
			if p.sizes[h] > p.sizes[big] {
				big = h
			}
		}
		attrs = append(attrs, slog.Int("in_flight", len(p.inFlight)), slog.Int64("largest", p.sizes[big]),
			slog.Int64("largest_s", int64(time.Since(p.inFlight[big]).Seconds())))
		if r, ok := p.reached[big]; ok && p.sizes[big] > 0 {
			attrs = append(attrs, slog.Int64("largest_pct", r*100/p.sizes[big]))
		}
	}
	if rss := peakRSS(); rss > 0 {
		attrs = append(attrs, slog.Int64("peak_rss", rss))
	}
	if ev.ETA > 0 {
		attrs = append(attrs, slog.Int64("eta_s", int64(ev.ETA.Seconds())))
	}
	attrs = append(attrs, why...)
	p.a.log.LogAttrs(context.Background(), slog.LevelInfo, "progress", attrs...)
}
