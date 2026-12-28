package reassemble

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
)

// checkBlob reads the bytes stored for h, by no cache if the store can, and reports whether
// they are h's. unchanged says whether they are still what was read. What cannot be read is
// an error, not a verdict: a disk may read the next time.
func (a *Archive) checkBlob(ctx context.Context, h Hash) (good bool, unchanged func(*Archive) (bool, error), err error) {
	unchanged = func(*Archive) (bool, error) { return true, nil }
	var b Blob
	o, direct := a.store.(proofOpener)
	if direct {
		var as any
		b, as, err = o.OpenForProof(h)
		unchanged = func(a *Archive) (bool, error) {
			o, ok := a.store.(proofOpener)
			if !ok {
				return false, nil
			}
			return o.Unchanged(h, as)
		}
	} else {
		b, err = a.store.OpenBlob(h)
	}
	if direct && errors.Is(err, ErrDamaged) {
		return false, unchanged, nil
	}
	if err != nil {
		return false, nil, err
	}
	defer b.Close()
	hh := a.id.New()
	_, err = io.CopyBuffer(writerOnly{hh}, &ctxReader{ctx, io.NewSectionReader(b, 0, b.Size())}, make([]byte, passBuffer))
	var pe *fs.PathError
	switch {
	case err == nil:
		return Hash(hh.Sum(nil)) == h, unchanged, nil
	case ctx.Err() != nil:
		return false, nil, context.Cause(ctx)
	case !direct || errors.As(err, &pe) || errors.Is(err, ErrNotFound):
		return false, nil, err
	}
	return false, unchanged, nil // read, and does not decode
}

// trashRotten moves to trash the blobs n is built from whose bytes are not theirs any more,
// and returns them. Recorded and of the right size, they would otherwise pass for stored, and
// an ingest of the same bytes would never replace them. Bytes kept for a provisional recipe
// are execProvisional's to judge.
func (a *Archive) trashRotten(ctx context.Context, n *node) []Hash {
	var out []Hash
	seen, walked := map[Hash]bool{}, map[*node]bool{}
	var walk func(n *node)
	walk = func(n *node) {
		if n == nil || walked[n] || ctx.Err() != nil {
			return
		}
		walked[n] = true
		for _, in := range n.inputs {
			walk(in)
		}
		if !n.blob || n.provisional || seen[n.hash] {
			return
		}
		seen[n.hash] = true
		if gone, err := a.trashIfRotten(ctx, n.hash); err != nil {
			a.logf("%s: checking its blob: %v", n.hash, err)
		} else if gone {
			out = append(out, n.hash)
		}
	}
	walk(n)
	return out
}

func (a *Archive) trashIfRotten(ctx context.Context, h Hash) (gone bool, err error) {
	good, unchanged, err := a.checkBlob(ctx, h)
	if err != nil || good {
		return false, err
	}
	err = a.batch(func(a *Archive) error {
		defer a.lockFrees()()
		gone = false
		if err := a.store.DropPins(a.now()); err != nil { // takes the write lock
			return err
		}
		if same, err := unchanged(a); err != nil || !same {
			return err
		}
		gone = true
		return a.store.TrashBlob(h, ReasonDamaged)
	})
	return gone && err == nil, err
}

// rottenError is err, of a build that read rotten, now in trash.
func rottenError(err error, rotten []Hash) error {
	if len(rotten) == 0 {
		return err
	}
	return fmt.Errorf("%w; damaged, so moved to trash: %s: ingest a file that holds it again to repair it", err, rotten[0])
}
