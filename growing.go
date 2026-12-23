package reassemble

import (
	"context"
	"fmt"
	"io"
	"sync"
)

// growing is an input being built to a temporary file, read at random while it is written:
// a read waits for the bytes it wants, or the build's end. Rebuilding a 695 MB delta before
// a database read a page of it was a quarter of verifying the database.
type growing struct {
	f    TempFile
	rw   sync.RWMutex // Write against ReadAt: a TempFile is not safe for both at once
	size int64

	mu      sync.Mutex
	cond    *sync.Cond
	written int64
	// gated: Write waits once it is reach past the furthest byte asked for (horizon): for a
	// build started by a range read, or one no one reads, which goes on only for the next
	// read of it
	gated   bool
	horizon int64
	stopped bool
	// readers pin the file: a close leaves it, discarding, until the last lets go
	readers    int
	discarding bool
	done       bool
	err        error
	stop       context.CancelFunc
	ended      chan struct{}
}

// startGrowing builds n into f in a goroutine.
func (a *Archive) startGrowing(ctx context.Context, n *node, f TempFile, gated bool) *growing {
	ctx, stop := context.WithCancel(ctx)
	g := &growing{f: f, size: n.size, stop: stop, ended: make(chan struct{}), gated: gated}
	g.cond = sync.NewCond(&g.mu)
	go func() {
		defer close(g.ended)
		// Shared by object: readers with plans of their own must not fail by this one's choices.
		err := a.retrying(ctx, n, 0, n.size, (*growingWriter)(g), true, func(ctx context.Context, w io.Writer) error { return a.runInner(ctx, n, w) })
		g.mu.Lock()
		g.done, g.err = true, err
		g.cond.Broadcast()
		g.mu.Unlock()
	}()
	return g
}

type growingWriter growing

// reach is how far past the furthest byte asked for a gated build goes.
const reach = 1 << 20

func (w *growingWriter) Write(p []byte) (int, error) {
	g := (*growing)(w)
	g.mu.Lock()
	for g.gated && !g.stopped && g.written >= g.horizon+reach {
		g.cond.Wait()
	}
	g.mu.Unlock()
	g.rw.Lock()
	k, err := g.f.Write(p)
	g.rw.Unlock()
	g.mu.Lock()
	g.written += int64(k)
	g.cond.Broadcast()
	g.mu.Unlock()
	return k, err
}

// reader reads g until ctx ends: a wait for bytes ends with it.
func (g *growing) reader(ctx context.Context) io.ReaderAt { return growingReader{g, ctx} }

type growingReader struct {
	g   *growing
	ctx context.Context
}

func (r growingReader) ReadAt(p []byte, off int64) (int, error) { return r.g.readAt(r.ctx, p, off) }

func (g *growing) readAt(ctx context.Context, p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("reassemble: negative offset %d", off)
	}
	want := min(off+int64(len(p)), g.size)
	g.mu.Lock()
	if want > g.horizon {
		g.horizon = want
		g.cond.Broadcast()
	}
	if g.written < want && !g.done {
		stop := context.AfterFunc(ctx, func() {
			g.mu.Lock()
			g.cond.Broadcast()
			g.mu.Unlock()
		})
		defer stop()
	}
	for g.written < want && !g.done && ctx.Err() == nil {
		g.cond.Wait()
	}
	written, err := g.written, g.err
	if !g.done && err == nil {
		err = ctx.Err()
	}
	g.mu.Unlock()
	if written < want {
		if err == nil {
			err = fmt.Errorf("reassemble: built %d bytes, want %d", written, g.size)
		}
		return 0, err
	}
	g.rw.RLock()
	defer g.rw.RUnlock()
	return g.f.ReadAt(p, off)
}

// gate has Write wait at reach past the furthest byte asked for, or not.
func (g *growing) gate(on bool) {
	g.mu.Lock()
	g.gated = on
	g.cond.Broadcast()
	g.mu.Unlock()
}

// has is how much has been written.
func (g *growing) has() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.written
}

// close stops the build if it is still going, waits for it, and frees the file.
func (g *growing) close() error {
	g.mu.Lock()
	g.stopped = true
	g.cond.Broadcast()
	g.mu.Unlock()
	g.stop()
	<-g.ended
	g.mu.Lock()
	g.discarding = true
	pinned := g.readers > 0
	g.mu.Unlock()
	if pinned {
		return nil
	}
	return g.f.Discard()
}

// pin keeps the file until unpin, whatever closes it meanwhile.
func (g *growing) pin() {
	g.mu.Lock()
	g.readers++
	g.mu.Unlock()
}

func (g *growing) unpin() error {
	g.mu.Lock()
	g.readers--
	last := g.readers == 0 && g.discarding
	g.mu.Unlock()
	if last {
		return g.f.Discard()
	}
	return nil
}
