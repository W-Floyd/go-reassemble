package reassemble

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/W-Floyd/go-reassemble/internal/chunktree"
)

// checkedRange serves [off, off+n) of an object, building the groups that cover it and
// checking each against the object's range table before any of its bytes are served: from
// the buffer it was checked in, so no byte reaches the caller unchecked.
//
// The check is the same for any identity hash: a group's leaf against the table's. Only
// where the table's trust comes from differs: in a BLAKE3 store its leaves recompute to the
// identity hash (chunktree.Parse); in another, the table was taken in the pass that took
// the identity hash, from the same bytes (Digester), and is trusted as recorded.
//
// Of an object with a provisional recipe, the groups are built through it, each one that
// checks recorded as proven (proveGroup) and the recipe proven once all are; one that does
// not is served from the bytes kept for it, as is the rest, and the recipe is dropped.
type checkedRange struct {
	a      *Archive
	ctx    context.Context
	node   *node
	kept   Blob       // the provisional recipe's kept bytes, while it is unsettled
	leaves [][32]byte // nil for an object of one group, checked against its identity hash
	r      io.ReadCloser
	buf    []byte
	free   func() // buf's
	win    []byte // checked bytes not yet read
	group  int64
	skip   int64 // bytes of the next group before the range
	left   int64 // range bytes not yet checked
}

// checkRange is OpenRange past its clamps, for a non-empty range of node.
func (a *Archive) checkRange(ctx context.Context, node *node, off, n int64) (io.ReadCloser, error) {
	ctx = withPath(ctx)
	var leaves [][32]byte
	if chunktree.Groups(node.size) > 1 {
		var err error
		if leaves, err = a.leaves(ctx, node); err != nil {
			return nil, err
		}
	}
	first, last := off/chunktree.GroupSize, (off+n-1)/chunktree.GroupSize
	start, end := first*chunktree.GroupSize, min(node.size, (last+1)*chunktree.GroupSize)
	c := &checkedRange{a: a, ctx: ctx, node: node, leaves: leaves, group: first, skip: off - start, left: n}
	build := node
	if node.provisional {
		kept, err := a.openBlob(node.hash)
		switch {
		case err == nil:
			c.kept = kept
			plain := *node
			plain.provisional, plain.fixed = false, true
			build = &plain
		case errors.Is(err, ErrNotFound): // proven since it was planned
			plain := *node
			plain.provisional = false
			build = &plain
		default:
			return nil, err
		}
	}
	r, err := a.openRange(ctx, build, start, end-start)
	if err != nil {
		c.Close()
		return nil, err
	}
	c.r = r
	return c, nil
}

// coversGroup says whether [off, off+n) of an object of size bytes holds a whole group of
// its range table: a read worth building through a provisional recipe to prove that group
// (provingRange), not just reading the bytes kept for it.
func coversGroup(size, off, n int64) bool {
	g := (off + chunktree.GroupSize - 1) / chunktree.GroupSize // the first group starting in it
	return g*chunktree.GroupSize < size && min(size, (g+1)*chunktree.GroupSize) <= off+n
}

// provingRange is an op's read of [off, off+n) of node, an input with a provisional recipe,
// built through it and checked a group at a time as a checked range is (checkRange), so that
// the read proves what it covers; ok is false, and nothing is read, without a range table
// recorded, which only a build of the whole could take.
func (a *Archive) provingRange(ctx context.Context, node *node, off, n int64) (_ io.ReadCloser, ok bool, _ error) {
	if chunktree.Groups(node.size) > 1 {
		t, err := a.store.ChunkTable(node.hash)
		if err != nil || t == nil {
			return nil, false, err
		}
	}
	r, err := a.checkRange(ctx, node, off, n)
	return r, err == nil, err
}

// leaves are node's range table, checked against its identity hash in a BLAKE3 store. An
// object stored before tables were recorded is built whole once, checked as Verify checks
// it, to take its table.
func (a *Archive) leaves(ctx context.Context, node *node) ([][32]byte, error) {
	key := "leaves/" + node.hash.String()
	if v, ok := a.cache.Get(key); ok {
		return v.([][32]byte), nil
	}
	t, err := a.store.ChunkTable(node.hash)
	if err != nil {
		return nil, err
	}
	if t == nil {
		if node.lazy != nil { // built whole
			if node, err = a.plannerFor(ctx).plan(node.hash); err != nil {
				return nil, err
			}
		}
		d, err := a.execPlanned(ctx, node, io.Discard, digestID) // digestID's digester records the table
		if err == nil {
			err = built(node, d)
		}
		if err != nil {
			return nil, err
		}
		if t, err = a.store.ChunkTable(node.hash); err != nil {
			return nil, err
		}
		if t == nil {
			return nil, fmt.Errorf("reassemble: %s: no range table recorded", node.hash)
		}
	}
	leaves, err := chunktree.Parse(t, node.size, a.id == HashBLAKE3, node.hash)
	if err != nil {
		return nil, fmt.Errorf("reassemble: %s: %w", node.hash, err)
	}
	if a.cache.max > 0 {
		a.cache.Put(key, leaves, int64(len(leaves))*32)
	}
	return leaves, nil
}

func (c *checkedRange) Read(p []byte) (int, error) {
	for len(c.win) == 0 {
		if c.left == 0 {
			return 0, io.EOF
		}
		if err := c.next(); err != nil {
			return 0, err
		}
	}
	k := copy(p, c.win)
	c.win = c.win[k:]
	return k, nil
}

// next reads and checks the next group, and puts its part of the range in win.
func (c *checkedRange) next() error {
	start := c.group * chunktree.GroupSize
	size := min(chunktree.GroupSize, c.node.size-start)
	if c.buf == nil {
		c.buf, c.free = Buffer(chunktree.GroupSize)
	}
	b := c.buf[:size]
	_, err := io.ReadFull(c.r, b)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	ok := err == nil && c.check(b)
	if c.kept != nil {
		if !ok && c.ctx.Err() == nil { // the recipe's fault: served from the kept bytes from here
			if err == nil {
				err = fmt.Errorf("bytes [%d, %d) fail its range table", start, start+size)
			}
			why := err
			c.r.Close()
			end := min(c.node.size, ((start+c.skip+c.left-1)/chunktree.GroupSize+1)*chunktree.GroupSize)
			c.r = io.NopCloser(io.NewSectionReader(c.kept, start, end-start))
			if _, err = io.ReadFull(c.r, b); err == nil && !c.check(b) {
				err = fmt.Errorf("reassemble: %s: the bytes kept for it fail its range table at %d", c.node.hash, start)
			}
			if err != nil { // changed on disk since: no judge of the recipe
				return errors.Join(err, why)
			}
			if !c.a.inconclusive(c.ctx, c.node.recipe, why) {
				if _, serr := c.a.settle(c.node.recipe, false, why); serr != nil {
					return serr
				}
			}
			c.kept = nil
			ok = true
		} else if ok {
			if err := c.a.proveGroup(c.node, c.group); err != nil {
				return err
			}
		}
	}
	if !ok && c.a.checkCopies(c.ctx, c.node) { // none of it served: read again without them
		return &goneError{c.node.hash, fmt.Errorf("%w: a copy it was read from", ErrNotFound)}
	}
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("reassemble: %s: bytes [%d, %d) built wrong: they fail its range table", c.node.hash, start, start+size)
	}
	win := b[c.skip:min(size, c.skip+c.left)]
	if c.left == int64(len(win)) {
		// The last group waits for the build's end: an op that broke its contract past the
		// range (an over-write, a failure) is reported, not served past.
		if k, err := c.r.Read(make([]byte, 1)); k > 0 || err != io.EOF {
			if err == nil || err == io.EOF {
				err = fmt.Errorf("reassemble: %s: range built past its end", c.node.hash)
			}
			return err
		}
	}
	c.win = win
	c.left -= int64(len(c.win))
	c.skip = 0
	c.group++
	return nil
}

// check is group c.group's bytes b against the table, or for an object of one group, its
// identity hash.
func (c *checkedRange) check(b []byte) bool {
	if c.leaves == nil {
		return c.a.id.Sum(b) == c.node.hash
	}
	return chunktree.Leaf(c.a.id == HashBLAKE3, b, uint64(c.group)) == c.leaves[c.group]
}

func (c *checkedRange) Close() error {
	if c.free != nil {
		c.free()
		c.buf, c.free, c.win = nil, nil, nil
	}
	if c.kept != nil {
		c.kept.Close()
	}
	if c.r == nil {
		return nil
	}
	return c.r.Close()
}
