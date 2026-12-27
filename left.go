package reassemble

import (
	"context"

	"github.com/W-Floyd/go-reassemble/internal/purge"
)

// LeftFile is a file of a store's that is no blob's: bytes deleted, whose file was not, or
// whose adoption never committed.
type LeftFile struct {
	ID         Hash
	Compressed bool
	Stored     int64 // its bytes on disk
}

// LeftFinder is a Store whose blobs' files can outlast them.
type LeftFinder interface {
	// LeftFiles calls fn with each, from the index and the names on disk, reading none.
	LeftFiles(ctx context.Context, fn func(LeftFile) error) error
	// StillLeft reports whether l is one yet, no adoption of it, by any process, being under
	// way. In a batch, that holds until the batch commits.
	StillLeft(l LeftFile) (bool, error)
	// DestroyLeft deletes l for good, once the batch it is called in has committed.
	DestroyLeft(p purge.Permit, l LeftFile) error
}

// SweepOptions is what Sweep does.
type SweepOptions struct {
	DryRun bool // destroy nothing, report what would be
}

// SweepReport is what Sweep found.
type SweepReport struct {
	Files     int   // destroyed, of objects that build without them
	Bytes     int64 // theirs, on disk
	Kept      []LeftFile
	KeptBytes int64
}

// sweepChunk is how many files one hold of the store's write lock takes.
const sweepChunk = 256

// Sweep destroys the files a store has that are no blob's (LeftFinder), which gc, going by the
// index, does not see. One whose object does not build without it, by proven recipes and
// blobs that are there, may be its last copy: it is kept, and reported; ingesting it stores
// it. Other work on the store, in any process, may go on meanwhile. A file whose deletion a
// reader holds up goes later, as those of DestroyProven do.
func (a *Archive) Sweep(ctx context.Context, o SweepOptions) (SweepReport, error) {
	defer a.writing()()
	var rep SweepReport
	lf, ok := a.store.(LeftFinder)
	if !ok {
		return rep, nil
	}
	var all []LeftFile
	if err := lf.LeftFiles(ctx, func(l LeftFile) error {
		all = append(all, l)
		return nil
	}); err != nil {
		return rep, err
	}
	ctx, t := a.countTask(ctx, "sweep", "store", "files", int64(len(all)))
	defer t.End()
	for len(all) > 0 {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		c := all[:min(len(all), sweepChunk)]
		all = all[len(c):]
		var got SweepReport
		if err := a.batch(func(a *Archive) error {
			got = SweepReport{}
			if err := a.store.DropPins(a.now()); err != nil { // takes the write lock
				return err
			}
			defer a.lockFrees()()
			lf := a.store.(LeftFinder)
			check := &buildCheck{ctx: ctx}
			for _, l := range c {
				if left, err := lf.StillLeft(l); err != nil {
					return err
				} else if !left {
					continue
				}
				ok, err := a.buildsProven(check, l.ID)
				if err != nil {
					return err
				}
				if !ok {
					got.Kept = append(got.Kept, l)
					got.KeptBytes += l.Stored
					continue
				}
				got.Files++
				got.Bytes += l.Stored
				if !o.DryRun {
					if err := lf.DestroyLeft(purge.Grant(), l); err != nil {
						return err
					}
				}
			}
			return nil
		}); err != nil {
			return rep, err
		}
		rep.Files += got.Files
		rep.Bytes += got.Bytes
		rep.Kept = append(rep.Kept, got.Kept...)
		rep.KeptBytes += got.KeptBytes
		t.Add(int64(len(c)))
	}
	return rep, nil
}

// buildsProven is check.builds, but false for h without a blob while a recipe of its is
// provisional: its file may be the bytes kept to judge it.
func (a *Archive) buildsProven(check *buildCheck, h Hash) (bool, error) {
	if stored, err := a.storedBlob(h); err != nil || stored {
		return stored, err
	}
	rs, err := a.store.Recipes(h)
	if err != nil {
		return false, err
	}
	for _, r := range rs {
		if a.isProvisional(r, true) {
			return false, nil
		}
	}
	return check.builds(a, h)
}

// leftFiles counts the store's left files, and their bytes.
func (a *Archive) leftFiles(ctx context.Context) (n int, bytes int64, err error) {
	if lf, ok := a.store.(LeftFinder); ok {
		err = lf.LeftFiles(ctx, func(l LeftFile) error {
			n++
			bytes += l.Stored
			return nil
		})
	}
	return n, bytes, err
}
