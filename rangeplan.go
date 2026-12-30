package reassemble

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"unsafe"
)

// lazyPlan plans objects for a range read as they are read: each node's inputs are looked up
// and chosen when its op first opens them, so that 8 KiB of a tar of 60,000 files costs the
// lookups of the few it is in, not of every object under it. A choice is made by an object's
// own recipes, without knowing that all beneath them can be built: one found not to be is
// given up for the next where it was made (retrying), and if none is left there, above it.
type lazyPlan struct {
	p *planner // its cache and epoch; it plans nothing

	mu     sync.Mutex
	looked map[Hash]looked
}

// lazyNode is what a node of a lazyPlan has instead of its inputs.
type lazyNode struct {
	l    *lazyPlan
	at   *trail    // the node, and what it is an input of
	skip []*Recipe // of the node's object, already given up

	mu    sync.Mutex
	kids  map[int]*node // inputs chosen
	batch int           // inputs to look up at the next miss
}

// trail is the way from an object to the one read: an option leading back into it is a cycle.
type trail struct {
	h  Hash
	up *trail
}

func (t *trail) has(h Hash) bool {
	for ; t != nil; t = t.up {
		if t.h == h {
			return true
		}
	}
	return false
}

// lazyError is an option a lazyPlan chose that cannot be built: another may.
type lazyError struct{ err error }

func (e *lazyError) Error() string { return e.err.Error() }
func (e *lazyError) Unwrap() error { return e.err }

func isLazy(err error) bool {
	var e *lazyError
	return errors.As(err, &e)
}

// planRange plans h for a range read: its whole plan if there is one at hand, else lazily.
func (a *Archive) planRange(ctx context.Context, h Hash) (*node, error) {
	p := a.plannerFor(ctx)
	if p.begin(); p.plansCached() {
		if n, ok := p.looks.plan(p.heldGen, p.copies, h); ok {
			return n, nil
		}
	}
	n, err := (&lazyPlan{p: p, looked: map[Hash]looked{}}).choose(ctx, h, nil, nil, nil)
	if isLazy(err) {
		return p.plan(h)
	}
	return n, err
}

// planBuild plans h to be built whole: lazily if it is a small part of what it is cut from,
// such as one of the parts an image is stored to build.
func (a *Archive) planBuild(ctx context.Context, h Hash) (*node, error) {
	n, err := a.planRange(ctx, h)
	if err != nil || n.lazy == nil || !n.provisional && n.isCut() {
		return n, err
	}
	return a.planWhole(ctx, h)
}

// isCut is whether n's op copies ranges of its inputs, and n is under half of them.
func (n *node) isCut() bool {
	if _, ok := n.op.(Layout); !ok {
		return false
	}
	var in int64
	for _, i := range n.recipe.Inputs {
		in += i.Size()
	}
	return n.size < in/2
}

// choose picks how to read h, an input of the last of at: the bytes the store or an ingest
// has, else the recipe, not in skip, estimated cheapest by its own inputs' sizes, one whose op
// builds ranges first. ahead are objects likely wanted next, to look up with it.
func (l *lazyPlan) choose(ctx context.Context, h Hash, at *trail, skip []*Recipe, ahead func() []Hash) (*node, error) {
	if at.has(h) {
		return nil, &lazyError{&UnbuildableError{h, []string{"cycle"}}}
	}
	lk, err := l.lookup(ctx, h, ahead)
	if err != nil {
		return nil, err
	}
	a, here := l.p.a, &trail{h, at}
	lazy := func(n *node) *node {
		n.lazy = &lazyNode{l: l, at: here, skip: skip, batch: 1}
		return n
	}
	var reasons []string
	var best *node
	bestRanged := false
	for _, r := range lk.recipes {
		prov := a.isProvisional(r, false)
		if slices.Contains(skip, r) || prov && lk.size < 0 {
			reasons = append(reasons, r.Op+": given up, or provisional")
			continue
		}
		if !prov && (lk.size >= 0 || best != nil && best.provisional) {
			continue // its bytes are at hand
		}
		n, err := a.nodeOf(r)
		if err == nil && slices.ContainsFunc(r.Inputs, func(in InputSpec) bool { return in.Ref != nil && here.has(in.Ref.ID) }) {
			err = fmt.Errorf("%s: cycle", r.Op)
		}
		if err != nil {
			reasons = append(reasons, err.Error())
			continue
		}
		_, ranged := n.op.(Ranged)
		if prov || best == nil || ranged && !bestRanged || ranged == bestRanged && n.cost < best.cost {
			best, bestRanged = n, ranged
			best.provisional = prov
		}
	}
	if best != nil && best.provisional {
		return lazy(best), nil
	}
	if hd := a.heldBytes(h); hd != nil {
		return &node{hash: h, size: hd.size, holding: hd, cost: float64(hd.size) / diskSpeed}, nil
	}
	if lk.size >= 0 {
		return &node{hash: h, size: lk.size, blob: true, cost: float64(lk.size) / diskSpeed}, nil
	}
	if n := l.p.copyNode(h); n != nil && len(lk.recipes) > 0 {
		return n, nil
	}
	switch {
	case best != nil:
		return lazy(best), nil
	case len(lk.recipes) == 0:
		return nil, &lazyError{fmt.Errorf("%w: %s", ErrNotFound, h)}
	}
	return nil, &lazyError{&UnbuildableError{h, reasons}}
}

// lookup is h's blob size and recipes. A miss asks the store for ahead's too, and once those
// are several, as in a read through many small inputs, for the inputs of all it found.
func (l *lazyPlan) lookup(ctx context.Context, h Hash, ahead func() []Hash) (looked, error) {
	if lk, ok := l.have(h); ok {
		return lk, nil
	}
	ask := []Hash{h}
	if ahead != nil {
		ask = append(ask, ahead()...)
	}
	if err := l.fetch(ctx, ask); err != nil {
		return looked{}, err
	}
	if len(ask) >= 8 {
		var next []Hash
		for _, x := range ask {
			lk, _ := l.have(x)
			if lk.size >= 0 {
				continue
			}
			for _, r := range lk.recipes {
				for _, in := range r.Inputs {
					if in.Ref != nil && len(next) < lookAheadBatch {
						next = append(next, in.Ref.ID)
					}
				}
			}
		}
		if err := l.fetch(ctx, next); err != nil {
			return looked{}, err
		}
	}
	lk, _ := l.have(h)
	return lk, nil
}

// have is h's lookup, if this plan or the archive's cache has it.
func (l *lazyPlan) have(h Hash) (looked, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	lk, ok := l.looked[h]
	if !ok {
		if lk, ok = l.p.looks.get(l.p.cached, h); ok {
			l.looked[h] = lk
		}
	}
	return lk, ok
}

// fetch looks up those of hs not had yet: few at once, so without a turn at planSlots, which
// a whole plan may hold for long.
func (l *lazyPlan) fetch(ctx context.Context, hs []Hash) error {
	var ask []Hash
	seen := map[Hash]bool{}
	for _, h := range hs {
		if _, ok := l.have(h); !ok && !seen[h] {
			seen[h] = true
			ask = append(ask, h)
		}
	}
	if len(ask) == 0 {
		return nil
	}
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if pl, ok := l.p.a.store.(PlanLookup); ok {
		found, err := l.p.ask(pl, ask)
		if err != nil {
			return err
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		for i, h := range ask {
			l.looked[h] = found[i]
		}
		return nil
	}
	size, recipes, err := l.p.lookup(ask[0]) // the rest one at a time, when wanted
	if err == nil {
		l.mu.Lock()
		l.looked[ask[0]] = looked{size, recipes}
		l.mu.Unlock()
	}
	return err
}

// input is n's input i, chosen now if n was planned lazily and it was not yet.
func (n *node) input(ctx context.Context, i int) (*node, error) {
	if n.inputs[i] != nil || n.lazy == nil {
		return n.inputs[i], nil
	}
	ln, ref := n.lazy, n.recipe.Inputs[i].Ref
	ln.mu.Lock()
	defer ln.mu.Unlock()
	if c := ln.kids[i]; c != nil {
		return c, nil
	}
	c, err := ln.l.choose(ctx, ref.ID, ln.at, nil, func() []Hash {
		var hs []Hash
		for _, in := range n.recipe.Inputs[i+1:] {
			if len(hs) >= ln.batch-1 {
				break
			}
			if in.Ref != nil {
				hs = append(hs, in.Ref.ID)
			}
		}
		ln.batch = min(2*ln.batch, lookAheadBatch)
		return hs
	})
	if err == nil && c.size != ref.Size {
		err = &lazyError{fmt.Errorf("%s is %d bytes, recipe says %d", ref.ID, c.size, ref.Size)}
	}
	if err != nil {
		return nil, fmt.Errorf("%s input %d: %w", n.recipe.Op, i, err)
	}
	if ln.kids == nil {
		ln.kids = map[int]*node{}
	}
	ln.kids[i] = c
	return c, nil
}

// retrying writes size bytes of n from off to w by build, and what is left by n's object's
// next option each time one chosen lazily turns out not to be buildable, or by a new plan if
// what n's reads has gone since (replan). With whole, a plan of all beneath the object is the
// last of the lazy ones.
func (a *Archive) retrying(ctx context.Context, n *node, off, size int64, w io.Writer, whole bool, build func(ctx context.Context, w io.Writer) error) error {
	ctx = withPath(ctx)
	cw := &countWriter{w: w}
	err := build(ctx, cw)
	for err != nil && !n.fixed && ctx.Err() == nil {
		if m := a.replan(ctx, n, err); m != nil {
			n = m
			if cw.n == size {
				return nil
			}
			if off+size == n.size { // maybe most of a large object, which a range is not for
				err = a.writeFrom(ctx, n, off+cw.n, cw)
			} else {
				err = a.writeRange(ctx, n, off+cw.n, size-cw.n, cw)
			}
			continue
		}
		if !isLazy(err) || n.provisional {
			return err
		}
		var m *node
		perr := err
		if n.lazy != nil {
			m, perr = n.lazy.l.choose(ctx, n.hash, n.lazy.at.up, append(slices.Clone(n.lazy.skip), n.recipe), nil)
		}
		if perr != nil {
			if !whole {
				return err
			}
			whole = false
			if m, perr = a.plannerFor(ctx).plan(n.hash); perr != nil {
				return err
			}
		}
		n = m
		if cw.n == size {
			return nil
		}
		err = a.writeRange(ctx, n, off+cw.n, size-cw.n, cw)
	}
	return err
}

// writeRange writes [off, off+size) of n to w, read or built.
func (a *Archive) writeRange(ctx context.Context, n *node, off, size int64, w io.Writer) error {
	if !n.blob && !n.isHeld() && !n.provisional {
		return a.buildRange(ctx, n, off, size, w)
	}
	r, err := a.openRange(ctx, n, off, size)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, r)
	if cerr := r.Close(); err == nil {
		err = cerr
	}
	return err
}

// checkedOp is a recipe found well formed by nodeOf, kept in the range cache: checking one of
// thousands of inputs, and hashing it, each time a block of its object is read costs more
// than the read. Holding the recipe keeps its address, the key, its own.
type checkedOp struct {
	r   *Recipe
	op  Op
	rid *recipeID
}

// nodeOf is r's node, its inputs not planned: its cost counts reading them as if stored.
func (a *Archive) nodeOf(r *Recipe) (*node, error) {
	var key string
	var c *checkedOp
	if len(r.Inputs) > 64 && a.cache.max > 0 {
		key = fmt.Sprintf("checked/%x", uintptr(unsafe.Pointer(r)))
		if v, ok := a.cache.Get(key); ok {
			c = v.(*checkedOp)
		}
	}
	if c == nil {
		op, err := a.checkOp(r)
		if err != nil {
			return nil, err
		}
		c = &checkedOp{r, op, &recipeID{}}
		if key != "" {
			a.cache.Put(key, c, recipeBytes(r))
		}
	}
	n := &node{hash: r.Target.ID, size: r.Target.Size, recipe: r, rid: c.rid, op: c.op, inputs: make([]*node, len(r.Inputs)),
		cost: c.op.Estimate().Seconds(r.Target.Size)}
	for _, in := range r.Inputs {
		n.cost += float64(in.Size()) / diskSpeed
	}
	return n, nil
}
