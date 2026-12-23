package reassemble

import (
	"context"
	"errors"
	"io"
	"maps"
	"sync"
)

// A plan is used for as long as its build runs, and pack, a redo or GC may meanwhile replace
// a blob it is yet to read by a recipe, or a recipe by another that reads other things. What
// is then not found is planned again from what is stored now, where it is opened, and if
// nothing builds it any more, what reads it is, up to the object built (Archive.replan).

// goneError is a planned blob found gone as it was opened.
type goneError struct {
	h   Hash
	err error // an ErrNotFound
}

func (e *goneError) Error() string { return e.err.Error() }
func (e *goneError) Unwrap() error { return e.err }

// goneBlobs are the planned blobs one build has found gone. Plans made again take them as
// not stored, whatever the store says: each has fewer to choose from than the last, so that
// a store missing what it says it has ends a build too.
type goneBlobs struct {
	mu  sync.Mutex
	m   map[Hash]bool
	was int // ever added
}

func (g *goneBlobs) add(h Hash) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.m[h] {
		if g.m == nil {
			g.m = map[Hash]bool{}
		}
		g.m[h] = true
		g.was++
	}
}

func (g *goneBlobs) now() (map[Hash]bool, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return maps.Clone(g.m), g.was
}

// back removes those stored again, and reports whether there were any.
func (g *goneBlobs) back(a *Archive) bool {
	hs, _ := g.now()
	any := false
	for h := range hs {
		if b, err := a.store.OpenBlob(h); err == nil {
			b.Close()
			g.mu.Lock()
			delete(g.m, h)
			g.mu.Unlock()
			any = true
		}
	}
	return any
}

// buildPath is what is being built above whatever ctx is passed to.
type buildPath struct {
	at   *trail
	gone *goneBlobs
}

type buildPathKey struct{}

func pathOf(ctx context.Context) (buildPath, bool) {
	p, ok := ctx.Value(buildPathKey{}).(buildPath)
	return p, ok
}

// withPath is ctx with a build's path, begun here if it is in none.
func withPath(ctx context.Context) context.Context {
	if _, ok := pathOf(ctx); ok {
		return ctx
	}
	return context.WithValue(ctx, buildPathKey{}, buildPath{gone: &goneBlobs{}})
}

// under is ctx for the inputs of h.
func under(ctx context.Context, h Hash) context.Context {
	p, ok := pathOf(ctx)
	if !ok {
		p.gone = &goneBlobs{}
	}
	return context.WithValue(ctx, buildPathKey{}, buildPath{&trail{h, p.at}, p.gone})
}

// replan is n's object planned again, now that reading or building it by n failed with err,
// if that is for want of what n's plan reads; nil if not, or if nothing else builds it. No
// option leading back to an object being built above it is taken: if that leaves none, what
// is above may have another. It takes no memory or scratch budget, which might wait for the
// build it is part of.
func (a *Archive) replan(ctx context.Context, n *node, err error) *node {
	if n.fixed || !errors.Is(err, ErrNotFound) || ctx.Err() != nil {
		return nil
	}
	path, ok := pathOf(ctx)
	if !ok {
		path.gone = &goneBlobs{}
	}
	var g *goneError
	if errors.As(err, &g) { // maybe from a build shared with others, which keeps its own
		path.gone.add(g.h)
	}
	for {
		p := a.plannerFor(ctx)
		// Bytes an ingest holds may go too, and what is stored builds without them.
		p.noHeld = true
		if p.gone, p.replans = path.gone.now(); p.replans <= n.replans {
			return nil // n was planned without all of those
		}
		for t := path.at; t != nil; t = t.up {
			p.path[t.h] = true
		}
		if m, perr := p.plan(n.hash); perr == nil && m.size == n.size {
			a.logf("%s: planned again: %v", n.hash, err)
			return m
		}
		if ctx.Err() != nil || !path.gone.back(a) {
			return nil
		}
	}
}

// replanning is a Random op's reader of n, which goes on by another plan when n's fails for
// want of what it reads.
type replanning struct {
	a   *Archive
	ctx context.Context
	n   *node

	mu   sync.RWMutex
	r    io.ReaderAt
	next *nodeInput
}

func (r *replanning) ReadAt(p []byte, off int64) (int, error) {
	r.mu.RLock()
	ra, was := r.r, r.next
	r.mu.RUnlock()
	k, err := ra.ReadAt(p, off)
	if was != nil || !errors.Is(err, ErrNotFound) { // next has a reader of its own to do so
		return k, err
	}
	r.mu.Lock()
	if r.next == nil {
		m := r.a.replan(r.ctx, r.n, err)
		if m == nil {
			r.mu.Unlock()
			return k, err
		}
		next := &nodeInput{a: r.a, ctx: withPath(r.ctx), n: m}
		nra, nerr := next.ReaderAt()
		if nerr != nil {
			next.close()
			r.mu.Unlock()
			return k, nerr
		}
		r.r, r.next = nra, next
	}
	ra = r.r
	r.mu.Unlock()
	return ra.ReadAt(p, off)
}

func (r *replanning) close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.next == nil {
		return nil
	}
	return r.next.close()
}

// inconclusive is whether err, of a build by provisional recipe rec, says nothing of it: the
// plan's failure, or that of something it reads, which was not found but builds again now.
func (a *Archive) inconclusive(ctx context.Context, rec *Recipe, err error) bool {
	if isLazy(err) {
		return true
	}
	if !errors.Is(err, ErrNotFound) {
		return false
	}
	for _, in := range rec.Inputs {
		if in.Ref != nil {
			if ok, berr := a.buildsNow(ctx, in.Ref.ID); berr == nil && !ok {
				return false
			}
		}
	}
	return true
}
