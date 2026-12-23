package reassemble

import (
	"context"
	"io"
	"time"
)

// SetAliasCheckpoint sets the smallest object whose alias hashing is journaled, and how
// often, and returns what restores them.
func SetAliasCheckpoint(from int64, every time.Duration) (restore func()) {
	f, e := aliasCheckpointFrom, aliasCheckpointEvery
	aliasCheckpointFrom, aliasCheckpointEvery = from, every
	return func() { aliasCheckpointFrom, aliasCheckpointEvery = f, e }
}

// SetSequentialWhole sets sequentialWhole, and returns what restores it.
func SetSequentialWhole(n int64) (restore func()) {
	old := sequentialWhole
	sequentialWhole = n
	return func() { sequentialWhole = old }
}

// EditAliasRecords has edit change h's checkpoints' version and states.
func (a *Archive) EditAliasRecords(h Hash, edit func(version *int, states [][]byte)) error {
	js, err := a.aliasJournals(h)
	if err != nil {
		return err
	}
	for _, j := range js {
		defer j.Close()
		b, err := j.Next()
		if err != nil {
			continue
		}
		r, err := decodeAliasRecord(b)
		if err != nil {
			return err
		}
		edit(&r.Version, r.States)
		if b, err = r.encode(); err == nil {
			if err = j.Keep(0); err == nil {
				err = j.Append(b)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// WriteFrom is writeFrom of h's plan.
func (a *Archive) WriteFrom(ctx context.Context, h Hash, off int64, w io.Writer) error {
	n, err := a.planner().plan(h)
	if err != nil {
		return err
	}
	return a.writeFrom(ctx, n, off, w)
}
