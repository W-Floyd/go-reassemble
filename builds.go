package reassemble

import (
	"container/list"
	"context"
	"io"
	"math"
	"sync"
	"time"
)

// DefaultBuildCache bounds the disk an archive keeps of objects built for random reads
// (WithBuildCache). A 350 MB delta base read by 61 deltas was rebuilt for each.
const DefaultBuildCache = 2 << 30

// WithBuildCache bounds the bytes of temporary files an archive keeps of objects built whole
// for random reads, once nothing reads them (DefaultBuildCache; 0: none kept), for the next
// read of the same object. Builds of an object running at once are shared whatever this is.
func WithBuildCache(n int64) Option { return func(a *Archive) { a.builds.max = n } }

// SetBuildCache changes WithBuildCache's bound while the archive is in use, discarding what
// no longer fits.
func (a *Archive) SetBuildCache(n int64) error {
	a.builds.mu.Lock()
	a.builds.max = n
	evict := a.builds.trim(n)
	a.builds.mu.Unlock()
	return discardAll(evict)
}

// BuildCache is what the archive keeps of objects built for random reads: Kept bytes of Max.
type BuildCache struct{ Kept, Max int64 }

func (a *Archive) BuildCache() BuildCache {
	a.builds.mu.Lock()
	defer a.builds.mu.Unlock()
	return BuildCache{a.builds.kept, a.builds.max}
}

// builds shares growing builds by object: one at a time per object, which every reader of it
// attaches to, kept once unread while they fit. What goes first is what saves least for its
// bytes (GreedyDual-Size-Frequency): its build's estimated seconds times the times it was
// read, a byte, plus the clock, which rises to each eviction's value so that what was once
// valued but is no longer read goes in time.
type builds struct {
	mu    sync.Mutex
	m     map[Hash]*sharedBuild
	idle  list.List // of *sharedBuild, built whole and unread
	kept  int64
	max   int64
	clock float64
}

// linger is how long a build no one reads goes on, for the next read: a browse reads an
// object a block at a time, each an open and a close.
const linger = 5 * time.Second

type sharedBuild struct {
	h     Hash
	g     *growing
	cost  float64 // the build's estimated seconds
	reads int     // attaches
	value float64 // while idle
	refs  int
	el    *list.Element // in idle
}

// attach is a reader of n's build: the one running or kept, or with start a new one. It
// returns nil if there is none and start is false. A build a range read starts (ranged)
// goes only as far as its readers ask; one that reads at random goes on to the end.
func (a *Archive) attach(ctx context.Context, n *node, start bool) (*growing, func() error, error) {
	return a.attachGated(ctx, n, start, false)
}

func (a *Archive) attachGated(ctx context.Context, n *node, start, ranged bool) (*growing, func() error, error) {
	b := &a.builds
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := b.m[n.hash]; s != nil {
		if failed(s.g) { // its readers discard it, or else this
			delete(b.m, n.hash)
			if s.el != nil {
				b.idle.Remove(s.el)
				s.el = nil
				b.kept -= s.g.size
				go s.g.close()
			}
		} else {
			s.refs++
			s.reads++
			if s.el != nil && !ranged {
				s.g.gate(false) // lingering, gated
			}
			if s.el != nil {
				b.idle.Remove(s.el)
				b.kept -= s.g.size
				s.el = nil
			}
			return s.g, a.reader(s), nil
		}
	}
	if !start {
		return nil, nil, nil
	}
	f, err := a.store.CreateTemp()
	if err != nil {
		return nil, nil, err
	}
	if b.m == nil {
		b.m = map[Hash]*sharedBuild{}
	}
	// Not ended by the reader that started it: by the last to let go.
	s := &sharedBuild{h: n.hash, g: a.startGrowing(context.WithoutCancel(ctx), n, f, ranged), cost: n.cost, reads: 1, refs: 1}
	b.m[n.hash] = s
	return s.g, a.reader(s), nil
}

// reader pins s's file for a reader, under b.mu, and returns what lets it go: once,
// however often it is called, so that no reader lets go of another's hold.
func (a *Archive) reader(s *sharedBuild) func() error {
	s.g.pin()
	var once sync.Once
	var err error
	return func() error {
		once.Do(func() {
			err = a.detach(s)
			if uerr := s.g.unpin(); err == nil {
				err = uerr
			}
		})
		return err
	}
}

func failed(g *growing) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.done && g.err != nil
}

// detach lets go of s: the last reader stops it if it is still building, and keeps it if
// built.
func (a *Archive) detach(s *sharedBuild) error {
	b := &a.builds
	b.mu.Lock()
	if s.refs--; s.refs > 0 {
		b.mu.Unlock()
		return nil
	}
	s.g.mu.Lock()
	done, ok := s.g.done, s.g.done && s.g.err == nil
	s.g.mu.Unlock()
	if !done && b.m[s.h] == s && s.g.size <= b.max {
		// Kept a while, counted as if built, going only as far as asked, then stopped unless
		// read again.
		s.g.gate(true)
		s.value = b.clock + float64(s.reads)*s.cost/float64(max(s.g.size, 1))
		s.el = b.idle.PushBack(s)
		b.kept += s.g.size
		evict := b.trim(b.max)
		b.mu.Unlock()
		time.AfterFunc(linger, func() { a.expire(s) })
		return discardAll(evict)
	}
	if ok && b.m[s.h] == s && s.g.size <= b.max {
		s.value = b.clock + float64(s.reads)*s.cost/float64(max(s.g.size, 1))
		s.el = b.idle.PushBack(s)
		b.kept += s.g.size
		evict := b.trim(b.max)
		b.mu.Unlock()
		return discardAll(evict)
	}
	if b.m[s.h] == s {
		delete(b.m, s.h)
	}
	b.mu.Unlock()
	return s.g.close()
}

// expire stops s if no one has read it since it lingered and it is still building.
func (a *Archive) expire(s *sharedBuild) {
	b := &a.builds
	b.mu.Lock()
	if s.el == nil || b.m[s.h] != s || s.refs > 0 {
		b.mu.Unlock()
		return
	}
	s.g.mu.Lock()
	ok := s.g.done && s.g.err == nil
	s.g.mu.Unlock()
	if ok {
		b.mu.Unlock()
		return
	}
	b.idle.Remove(s.el)
	s.el = nil
	b.kept -= s.g.size
	delete(b.m, s.h)
	b.mu.Unlock()
	s.g.close()
}

// trim takes the least valued off idle until it holds at most max bytes.
func (b *builds) trim(max int64) []*sharedBuild {
	var out []*sharedBuild
	for b.kept > max {
		least := b.idle.Front()
		for e := least.Next(); e != nil; e = e.Next() {
			if e.Value.(*sharedBuild).value < least.Value.(*sharedBuild).value {
				least = e
			}
		}
		s := b.idle.Remove(least).(*sharedBuild)
		s.el = nil
		b.clock = math.Max(b.clock, s.value)
		b.kept -= s.g.size
		delete(b.m, s.h)
		out = append(out, s)
	}
	return out
}

func discardAll(ss []*sharedBuild) error {
	var err error
	for _, s := range ss {
		if cerr := s.g.close(); err == nil {
			err = cerr
		}
	}
	return err
}

// dropKept discards every kept build.
func (a *Archive) dropKept() error {
	a.builds.mu.Lock()
	evict := a.builds.trim(0)
	a.builds.mu.Unlock()
	return discardAll(evict)
}

// sharedReader reads a shared build in order, from off, for n bytes.
type sharedReader struct {
	*io.SectionReader
	release func() error
}

func (r *sharedReader) Close() error { return r.release() }
