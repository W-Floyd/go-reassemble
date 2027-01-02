package reassemble

import (
	"container/list"
	"context"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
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
	mu      sync.Mutex
	m       map[Hash]*sharedBuild
	idle    list.List // of *sharedBuild, built whole and unread
	kept    int64
	max     int64
	clock   float64
	closing sync.WaitGroup // builds stopped by others, which did not wait for them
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
	// waits are the builds this one reads, by how many readers: attach adds none that would
	// close a cycle.
	waits map[*sharedBuild]int
}

type buildingKey struct{}

// building is the shared build ctx is part of, nil if none.
func building(ctx context.Context) *sharedBuild {
	s, _ := ctx.Value(buildingKey{}).(*sharedBuild)
	return s
}

// waitsFor is whether s reads t, or a build that does. builds.mu is held.
func (s *sharedBuild) waitsFor(t *sharedBuild) bool {
	seen := map[*sharedBuild]bool{}
	var walk func(s *sharedBuild) bool
	walk = func(s *sharedBuild) bool {
		if s == t {
			return true
		}
		if seen[s] {
			return false
		}
		seen[s] = true
		for w := range s.waits {
			if walk(w) {
				return true
			}
		}
		return false
	}
	return walk(s)
}

// attach is a reader of n's build: the one running or kept, or with start a new one. It
// returns nil if there is none and start is false. A build a range read starts (ranged)
// goes only as far as its readers ask; one that reads at random goes on to the end.
//
// Builds are shared by object, whatever plan each reader has of it, and plans of different
// ages may build an object from one built from it. A build that would so wait for itself gets
// one of its own, by its own plan, which is finite: or nil, if ranged or not to start.
func (a *Archive) attach(ctx context.Context, n *node, start bool) (*growing, func() error, error) {
	return a.attachGated(ctx, n, start, false)
}

func (a *Archive) attachGated(ctx context.Context, n *node, start, ranged bool) (*growing, func() error, error) {
	by := building(ctx)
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
		} else if by != nil && s.waitsFor(by) {
			if !start || ranged {
				return nil, nil, nil
			}
			f, err := a.store.CreateTemp()
			if err != nil {
				return nil, nil, err
			}
			g := a.startGrowing(ctx, n, f, false)
			return g, sync.OnceValue(g.close), nil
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
			return s.g, a.reader(s, by), nil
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
	s := &sharedBuild{h: n.hash, cost: n.cost, reads: 1, refs: 1}
	s.g = a.startGrowing(context.WithValue(context.WithoutCancel(ctx), buildingKey{}, s), n, f, ranged)
	b.m[n.hash] = s
	return s.g, a.reader(s, by), nil
}

// reader pins s's file for a reader, part of build by if not nil, under b.mu, and returns
// what lets it go: once, however often it is called, so that no reader lets go of another's
// hold.
func (a *Archive) reader(s, by *sharedBuild) func() error {
	s.g.pin()
	if by != nil {
		if by.waits == nil {
			by.waits = map[*sharedBuild]int{}
		}
		by.waits[s]++
	}
	var once sync.Once
	var err error
	return func() error {
		once.Do(func() {
			if by != nil {
				a.builds.mu.Lock()
				if by.waits[s]--; by.waits[s] == 0 {
					delete(by.waits, s)
				}
				a.builds.mu.Unlock()
			}
			err = a.detach(s, by)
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

// detach lets go of s, for build by if not nil: the last reader stops it if it is still
// building, and keeps it if built.
func (a *Archive) detach(s, by *sharedBuild) error {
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
		return b.discard(evict, by)
	}
	if ok && b.m[s.h] == s && s.g.size <= b.max {
		s.value = b.clock + float64(s.reads)*s.cost/float64(max(s.g.size, 1))
		s.el = b.idle.PushBack(s)
		b.kept += s.g.size
		evict := b.trim(b.max)
		b.mu.Unlock()
		return b.discard(evict, by)
	}
	if b.m[s.h] == s {
		delete(b.m, s.h)
	}
	b.mu.Unlock()
	return b.discard([]*sharedBuild{s}, by)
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

// moved is a number that changes as builds go on.
func (b *builds) moved() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := int64(len(b.m))
	for _, s := range b.m {
		n += s.g.has()
	}
	return n
}

// waiting is each unfinished build with readers, and the builds it reads, for the log.
func (b *builds) waiting() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	readBy := map[*sharedBuild]int{} // other builds
	for _, s := range b.m {
		for w, n := range s.waits {
			readBy[w] += n
		}
	}
	var out []string
	for _, s := range b.m {
		s.g.mu.Lock()
		done, written := s.g.done, s.g.written
		s.g.mu.Unlock()
		if done || s.refs == 0 {
			continue
		}
		l := fmt.Sprintf("%s (%d of %d bytes, %d readers, %d of them builds)", s.h, written, s.g.size, s.refs, readBy[s])
		var on []string
		for w := range s.waits {
			on = append(on, w.h.String())
		}
		if slices.Sort(on); len(on) > 0 {
			l += " reads " + strings.Join(on, ", ")
		}
		out = append(out, l)
	}
	slices.Sort(out)
	return out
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

// discard closes ss, let go of by build by if not nil: that waits for none still building, which
// may be by itself, or be waiting for it.
func (b *builds) discard(ss []*sharedBuild, by *sharedBuild) error {
	if by == nil {
		return discardAll(ss)
	}
	var ended []*sharedBuild
	for _, s := range ss {
		select {
		case <-s.g.ended:
			ended = append(ended, s)
		default:
			b.closing.Go(func() { s.g.close() })
		}
	}
	return discardAll(ended)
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
	err := discardAll(evict)
	a.builds.closing.Wait()
	return err
}

// sharedReader reads a shared build in order, from off, for n bytes.
type sharedReader struct {
	*io.SectionReader
	release func() error
}

func (r *sharedReader) Close() error { return r.release() }
