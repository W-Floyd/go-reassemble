package reassemble

import (
	"fmt"
	"io"
	"sync"
	"time"
)

// progress logs how far a long pass over blobs has got, at the start and every
// progressEvery, so it can be watched and its end estimated.
type progress struct {
	a          *Archive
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
	p := &progress{a: a, sizes: sizes, start: time.Now(), n: int64(len(blobs)), inFlight: map[Hash]time.Time{}, reached: map[Hash]int64{}, quit: make(chan struct{}), gone: make(chan struct{})}
	for _, h := range blobs {
		p.bytes += sizes[h]
	}
	a.logf("%s %d blobs, %s", verb, p.n, mb(p.bytes))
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
	p.mu.Unlock()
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
}

// log estimates the end by bytes: work grows with its input. Blobs skipped quickly make the
// estimate rough.
func (p *progress) log() {
	p.mu.Lock()
	defer p.mu.Unlock()
	elapsed := time.Since(p.start)
	line := fmt.Sprintf("progress: %d/%d blobs, %s/%s, %s elapsed", p.doneN, p.n, mb(p.doneBytes), mb(p.bytes), elapsed.Round(time.Second))
	if len(p.inFlight) > 0 {
		var big Hash
		for h := range p.inFlight {
			if p.sizes[h] > p.sizes[big] {
				big = h
			}
		}
		line += fmt.Sprintf(", %d in flight (largest %s, %s so far", len(p.inFlight), mb(p.sizes[big]), time.Since(p.inFlight[big]).Round(time.Second))
		if r, ok := p.reached[big]; ok && p.sizes[big] > 0 {
			line += fmt.Sprintf(", %d%% read", r*100/p.sizes[big])
		}
		line += ")"
	}
	if p.doneBytes > 0 && p.doneBytes < p.bytes {
		eta := time.Duration(float64(elapsed) * float64(p.bytes-p.doneBytes) / float64(p.doneBytes))
		line += fmt.Sprintf(", eta ~%s", eta.Round(time.Second))
	}
	p.a.logf("%s", line)
}
