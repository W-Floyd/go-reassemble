package reassemble

import (
	"context"
	"fmt"
	"io"

	"github.com/W-Floyd/go-reassemble/internal/chunktree"
)

// checkedRange serves [off, off+n) of an object, building the groups that cover it and
// checking each against the object's range table before any of its bytes are served: from
// the buffer it was checked in, so no byte reaches the caller unchecked.
type checkedRange struct {
	a      *Archive
	node   *node
	leaves [][32]byte // nil for an object of one group, checked against its identity hash
	r      io.ReadCloser
	buf    []byte
	win    []byte // checked bytes not yet read
	group  int64
	skip   int64 // bytes of the next group before the range
	left   int64 // range bytes not yet checked
}

// checkRange is OpenRange past its clamps, for a non-empty range of node.
func (a *Archive) checkRange(ctx context.Context, node *node, off, n int64) (io.ReadCloser, error) {
	var leaves [][32]byte
	if chunktree.Groups(node.size) > 1 {
		var err error
		if leaves, err = a.leaves(ctx, node); err != nil {
			return nil, err
		}
	}
	first, last := off/chunktree.GroupSize, (off+n-1)/chunktree.GroupSize
	start, end := first*chunktree.GroupSize, min(node.size, (last+1)*chunktree.GroupSize)
	r, err := a.openRange(ctx, node, start, end-start)
	if err != nil {
		return nil, err
	}
	return &checkedRange{a: a, node: node, leaves: leaves, r: r, group: first, skip: off - start, left: n}, nil
}

// leaves are node's range table, checked against its identity hash in a BLAKE3 store. An
// object stored before tables were recorded is built whole once, checked as Verify checks
// it, to take its table.
func (a *Archive) leaves(ctx context.Context, node *node) ([][32]byte, error) {
	t, err := a.store.ChunkTable(node.hash)
	if err != nil {
		return nil, err
	}
	if t == nil {
		d, err := a.exec(ctx, node, io.Discard, digestID) // digestID's digester records the table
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
		c.buf = make([]byte, chunktree.GroupSize)
	}
	b := c.buf[:size]
	if _, err := io.ReadFull(c.r, b); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	var ok bool
	if c.leaves == nil {
		ok = c.a.id.Sum(b) == c.node.hash
	} else {
		ok = chunktree.Leaf(c.a.id == HashBLAKE3, b, uint64(c.group)) == c.leaves[c.group]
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

func (c *checkedRange) Close() error { return c.r.Close() }
