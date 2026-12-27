package reassemble

import (
	"context"
	"io"
)

// SettleChild spools r and settles it as a child of an analysis under way, holding its bytes
// as Emitter.Child does, and returns its hash and what the analysis's end calls.
func (a *Archive) SettleChild(r io.Reader) (Hash, func(), error) {
	src, d, err := a.open(r)
	if err != nil {
		return Hash{}, nil, err
	}
	e := &emitter{a: a}
	if _, err := e.settle(d, src, nil); err != nil {
		return Hash{}, nil, err
	}
	return d.ID, e.release, nil
}

// PlanStored plans h, and returns what opens its bytes as planned, without building: held
// bytes, or its blob.
func (a *Archive) PlanStored(h Hash) (open func() (io.ReadCloser, error), err error) {
	n, err := a.planner().plan(h)
	if err != nil {
		return nil, err
	}
	return func() (io.ReadCloser, error) {
		b, err := a.openStored(context.Background(), n)
		if err != nil {
			return nil, err
		}
		return struct {
			io.Reader
			io.Closer
		}{io.NewSectionReader(b, 0, n.size), b}, nil
	}, nil
}

// SettleProven settles r, provisional, as a build through it that proved it does.
func (a *Archive) SettleProven(r *Recipe) error { _, err := a.settle(r, true, nil); return err }

// HoldBytes holds r for h, as an ingest does a child read in place, until release.
func (a *Archive) HoldBytes(h Hash, r io.ReaderAt, size int64) (release func()) {
	c := a.hold(h, &source{ReaderAt: r, size: size}, size)
	return func() { a.release(c) }
}

// FreeBlob deletes h's blob if h builds without it, and says whether it did.
func (a *Archive) FreeBlob(h Hash) (bool, error) {
	return a.free(context.Background(), h, deletion{blob: true, why: ReasonDecomposed})
}

// FreeRecipe is FreeBlob, of h's recipe id.
func (a *Archive) FreeRecipe(h, id Hash) (bool, error) {
	return a.free(context.Background(), h, deletion{recipes: []Hash{id}, why: ReasonPruned})
}
