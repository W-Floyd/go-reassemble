package reassemble

import (
	"context"
	"errors"
)

var errUndo = errors.New("rolled back")

// KeptBuilds is what a new session is told of h by what is kept of those before.
func (a *Archive) KeptBuilds(ctx context.Context, h Hash) (bool, error) {
	known, err := a.kept.among(ctx, a, []Hash{h}, map[Hash]bool{}, nil)
	return known[h], err
}

// SessionBuilds is what a new session is told of the object do stores in its batch, rolled back if it does not build.
func (a *Archive) SessionBuilds(ctx context.Context, do func(st Store) Hash) (ok bool, err error) {
	err = a.batch(func(a *Archive) error {
		ok, err = (&session{}).builds(ctx, a, do(a.store))
		if err == nil && !ok {
			return errUndo
		}
		return err
	})
	if err == errUndo {
		err = nil
	}
	return ok, err
}

// CountAtOnce has checks of what builds be tasks from their first recipe on.
func CountAtOnce() (undo func()) {
	was := countLateAfter
	countLateAfter = 0
	return func() { countLateAfter = was }
}

// HoldKept has every check of what is stored wait, as for another ingest's, until letGo.
func (a *Archive) HoldKept() (letGo func()) {
	a.kept.mu.Lock()
	return a.kept.mu.Unlock
}
