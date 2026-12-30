package reassemble

import (
	"context"
	"fmt"
)

// leastSpare is the least an object is to be looked for beside the store: a smaller one is as soon
// built.
const leastSpare = 1 << 20

// TrashReader is a Store whose trash can be read. A blob in trash is its object's bytes for as long
// as it is there, though nothing may count on it: it can go at any time. One trashed because its
// bytes were not its object's (ReasonDamaged, ReasonReplaced) is never given.
type TrashReader interface {
	// InTrash reports whether OpenTrashed would give h, of size bytes.
	InTrash(h Hash, size int64) (bool, error)
	// OpenTrashed returns ErrNotFound if h is not in trash.
	OpenTrashed(h Hash) (Blob, error)
}

// spareNode is best's object read from trash, or its copy, if that is cheaper. It is only for p
// that wants bytes (spare), and best is how the store builds the object: what only trash or a copy
// has does not build, and is not planned to.
func (p *planner) spareNode(best *node) *node {
	h, a := best.hash, p.a
	cost := float64(best.size) / diskSpeed
	if best.recipe == nil || best.provisional || best.size < leastSpare || p.gone[h] || best.cost <= cost {
		return nil
	}
	n := &node{hash: h, size: best.size, cost: cost, replans: p.replans}
	if size, ok := a.copyOf(h); ok && size == n.size {
		n.copy = true
		return n
	}
	tr, ok := a.store.(TrashReader)
	if !ok {
		return nil
	}
	in, err := tr.InTrash(h, n.size)
	if err != nil {
		a.logf("%s: looking in trash: %v", h, err)
	}
	if !in {
		return nil
	}
	n.trash = true
	return n
}

// openTrashed opens h's bytes in trash, of a plan. If they have been purged, it is planned around
// (replan), by the store alone.
func (a *Archive) openTrashed(h Hash, size int64) (Blob, error) {
	b, err := a.store.(TrashReader).OpenTrashed(h)
	if err == nil && b.Size() != size {
		b.Close()
		err = fmt.Errorf("%s in trash: %d bytes, not %d", h, b.Size(), size)
	}
	if err != nil {
		return nil, &goneError{h, fmt.Errorf("%w: %w", ErrNotFound, err)}
	}
	return b, nil
}

// bytesOf is n, or its object from wherever it is cheapest to read. Only for its bytes: how n
// itself builds is how the object will be read once trash is purged.
func (a *Archive) bytesOf(ctx context.Context, n *node) *node {
	if n.recipe == nil {
		return n
	}
	p := a.plannerFor(ctx)
	p.spare = true
	if m, err := p.plan(n.hash); err == nil && m.size == n.size {
		return m
	}
	return n
}
