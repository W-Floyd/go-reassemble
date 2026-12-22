package reassemble

import (
	"context"
	"io"
	"sync"
	"time"
)

// pendingDigest is a top object's identity hashed alongside its decomposition rather than in
// a pass before it: a hash pass of a file larger than the page cache read it all from disk,
// and decomposition read it again. Its reads trail decomposition's (s.top's furthest), so
// they find the page cache warm, until released: by the first call for the digest, or once
// decomposition ends, it hashes the rest at its own pace.
type pendingDigest struct {
	size    int64
	release chan struct{}
	once    sync.Once
	done    chan struct{}
	d       Digests
	err     error
}

// hashPending starts hashing r's size bytes, reading no further than top's furthest until
// released. What is left then is reported as "hashing" name, as WithProgressMin asks: before,
// it is just behind what top shows, and after, top shows nothing of it.
func (a *Archive) hashPending(ctx context.Context, r io.ReaderAt, size int64, name string, top *streamProgress) *pendingDigest {
	p := &pendingDigest{size: size, release: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(p.done)
		dg := a.newDigester(size)
		buf := make([]byte, min(size, passBuffer))
		var prog *streamProgress
		defer func() { prog.stop() }()
		alone := int64(-1) // where it was when released
		for off := int64(0); off < size; {
			n := min(int64(len(buf)), size-off)
			for top.furthest() < off+n && !p.released() {
				if err := ctx.Err(); err != nil {
					p.err = err
					return
				}
				time.Sleep(earlyPoll)
			}
			if alone < 0 && p.released() {
				alone = off
				prog, _ = a.startStream(ctx, "hashing", name, size-off, nil)
				prog.arm()
			}
			if _, err := r.ReadAt(buf[:n], off); err != nil {
				p.err = err
				return
			}
			dg.Write(buf[:n])
			prog.reached(off-alone, n)
			off += n
		}
		p.d = dg.Sum()
	}()
	return p
}

func (p *pendingDigest) released() bool {
	select {
	case <-p.release:
		return true
	default:
		return false
	}
}

// get releases the hash and waits for it.
func (p *pendingDigest) get() (Digests, error) {
	p.once.Do(func() { close(p.release) })
	<-p.done
	return p.d, p.err
}
