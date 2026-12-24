package reassemble

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync"
)

// holding is a child's bytes held for every emitter that settled the child, until the last
// lets go. A scratch copy is one for them all. A source read in place reads through its
// parent, gone soon after its own emitter lets go, so each emitter's own is kept beside the
// others' and reads go on from those left.
type holding struct {
	size int64

	mu      sync.Mutex
	scratch *source
	refs    int       // emitters sharing scratch
	inPlace []*source // one per emitter that has no share of scratch
}

// heldChild is an emitter's hold on child h: src, read in place, or if nil a share of the
// scratch copy.
type heldChild struct {
	h   Hash
	src *source
}

// hold holds h's bytes for an emitter, by src, which is the holding's from here.
func (a *Archive) hold(h Hash, src *source, size int64) heldChild {
	a.heldMu.Lock()
	defer a.heldMu.Unlock()
	hd := a.held[h]
	if hd == nil {
		if a.held == nil {
			a.held = map[Hash]*holding{}
		}
		hd = &holding{size: size}
		a.held[h] = hd
		a.heldGen.Add(1)
	}
	hd.mu.Lock()
	defer hd.mu.Unlock()
	switch {
	case hd.scratch != nil:
		src.Discard()
	case src.tmp != nil:
		hd.scratch = src
	default:
		hd.inPlace = append(hd.inPlace, src)
		return heldChild{h, src}
	}
	hd.refs++
	return heldChild{h: h}
}

// release lets go of c. The scratch copy goes with its last share, once no read has it
// pinned; a source read in place is no longer read through once this returns.
func (a *Archive) release(c heldChild) {
	a.heldMu.Lock()
	hd := a.held[c.h]
	if hd == nil {
		a.heldMu.Unlock()
		return
	}
	hd.mu.Lock()
	gone := c.src
	if gone != nil {
		hd.inPlace = slices.DeleteFunc(hd.inPlace, func(s *source) bool { return s == gone })
	} else if hd.refs--; hd.refs == 0 {
		gone, hd.scratch = hd.scratch, nil
	}
	if hd.scratch == nil && len(hd.inPlace) == 0 {
		delete(a.held, c.h)
		a.heldGen.Add(1)
	}
	hd.mu.Unlock()
	a.heldMu.Unlock()
	if gone != nil {
		gone.Discard()
	}
}

func (a *Archive) heldBytes(h Hash) *holding {
	a.heldMu.Lock()
	defer a.heldMu.Unlock()
	return a.held[h]
}

// plansHeld is whether n reads bytes held, not the store's.
func (a *Archive) plansHeld(n *node) bool {
	a.heldMu.Lock()
	none := len(a.held) == 0
	a.heldMu.Unlock()
	if none {
		return false
	}
	seen := map[*node]bool{}
	var holds func(n *node) bool
	holds = func(n *node) bool {
		if n == nil || seen[n] {
			return false
		}
		seen[n] = true
		return n.holding != nil || slices.ContainsFunc(n.inputs, holds)
	}
	return holds(n)
}

// sources are what hd's bytes can be read from now.
func (hd *holding) sources() []*source {
	hd.mu.Lock()
	defer hd.mu.Unlock()
	out := slices.Clone(hd.inPlace)
	if hd.scratch != nil {
		out = append(out, hd.scratch)
	}
	slices.Reverse(out) // the last to settle likely lasts longest
	return out
}

// openHeld reads n, planned on held bytes: a scratch copy, pinned until Close, or whichever
// source read in place is left at each read, or if none is, what the store has.
func (a *Archive) openHeld(ctx context.Context, n *node) (Blob, error) {
	srcs := n.holding.sources()
	if len(srcs) == 0 {
		return a.openUnheld(ctx, n)
	}
	if s := srcs[0]; s.tmp != nil && s.pin() {
		return heldBlob{io.NewSectionReader(s, 0, n.size), func() error { s.unpin(); return nil }}, nil
	}
	r := &heldReader{a: a, ctx: ctx, n: n}
	return heldBlob{io.NewSectionReader(r, 0, n.size), r.close}, nil
}

// openUnheld reads n, whose held bytes were let go since it was planned: its blob, or if it
// was decomposed, a build of it.
func (a *Archive) openUnheld(ctx context.Context, n *node) (Blob, error) {
	in := &nodeInput{a: a, ctx: withPath(ctx), n: &node{hash: n.hash, size: n.size, blob: true}}
	ra, err := in.ReaderAt()
	if err != nil {
		in.close()
		return nil, err
	}
	return heldBlob{io.NewSectionReader(ra, 0, n.size), in.close}, nil
}

type heldBlob struct {
	*io.SectionReader
	close func() error
}

func (b heldBlob) Close() error { return b.close() }

type heldReader struct {
	a   *Archive
	ctx context.Context
	n   *node

	mu     sync.Mutex
	unheld Blob // once nothing held is left
}

func (r *heldReader) ReadAt(p []byte, off int64) (int, error) {
	var failed error // a source whose own analysis is ending may fail where another does not
	for _, s := range r.n.holding.sources() {
		done := s.end
		if s.tmp != nil { // discarded, it is still begun
			if done = s.unpin; !s.pin() {
				continue
			}
		} else if !s.begin() {
			continue
		}
		n, err := s.ReadAt(p, off)
		done()
		if err == nil || err == io.EOF {
			return n, err
		}
		failed = err
	}
	r.mu.Lock()
	if r.unheld == nil {
		b, err := r.a.openUnheld(r.ctx, r.n)
		if err != nil {
			r.mu.Unlock()
			return 0, errors.Join(failed, err)
		}
		r.unheld = b
	}
	b := r.unheld
	r.mu.Unlock()
	return b.ReadAt(p, off)
}

func (r *heldReader) close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.unheld == nil {
		return nil
	}
	return r.unheld.Close()
}
