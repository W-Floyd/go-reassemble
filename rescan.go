package reassemble

import (
	"cmp"
	"context"
	"io"
	"slices"
)

// RescanReport says what a rescan changed.
type RescanReport struct {
	Tried, Decomposed int
	Freed             int64 // bytes of blobs deleted because a recipe now builds them
}

// Rescan offers every stored blob to the analyzers again, largest first, so objects stored
// before an analyzer existed are decomposed. A blob whose new recipe verifies is deleted,
// unless WithKeepBlobs. Each blob gets the hint its container recorded for it.
//
// It retries every blob each time: recording which analyzer versions tried which object
// (state/analyzed.db in the plan) is not built yet.
func (a *Archive) Rescan(ctx context.Context) (RescanReport, error) {
	hints := map[Hash]Hint{}
	err := a.store.AllRecipes(func(r *Recipe) error {
		if r.Meta == nil {
			return nil
		}
		for _, e := range r.Meta.Entries {
			if in := r.Inputs[e.Input]; in.Ref != nil {
				hints[in.Ref.SHA256] = Hint{Path: e.Path, Kind: e.Kind}
			}
		}
		return nil
	})
	if err != nil {
		return RescanReport{}, err
	}
	type blob struct {
		h    Hash
		size int64
	}
	var blobs []blob
	if err := a.store.Blobs(func(h Hash, size int64) error {
		blobs = append(blobs, blob{h, size})
		return nil
	}); err != nil {
		return RescanReport{}, err
	}
	slices.SortFunc(blobs, func(x, y blob) int { return cmp.Compare(y.size, x.size) })

	var rep RescanReport
	for _, b := range blobs {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		if rs, err := a.store.Recipes(b.h); err != nil {
			return rep, err
		} else if len(rs) > 0 {
			continue // kept on purpose beside a recipe, or decomposed earlier in this rescan
		}
		err := a.batch(func() error {
			ok, err := a.rescanBlob(ctx, b.h, hints[b.h])
			if err != nil {
				return err
			}
			rep.Tried++
			if !ok {
				return nil
			}
			rep.Decomposed++
			if !a.keepBlobs {
				if err := a.store.DeleteBlob(b.h); err != nil {
					return err
				}
				rep.Freed += b.size
			}
			return nil
		})
		if err != nil {
			return rep, err
		}
	}
	return rep, nil
}

func (a *Archive) rescanBlob(ctx context.Context, h Hash, hint Hint) (bool, error) {
	bl, err := a.store.OpenBlob(h)
	if err != nil {
		return false, err
	}
	defer bl.Close()
	dg := NewDigester()
	if _, err := io.Copy(dg, io.NewSectionReader(bl, 0, bl.Size())); err != nil {
		return false, err
	}
	obj := &blobObject{bl, dg.Sum(), hint}
	s := newSession()
	s.active[h] = true
	return a.decompose(ctx, obj, 0, s)
}

type blobObject struct {
	b    Blob
	d    Digests
	hint Hint
}

func (o *blobObject) ReadAt(p []byte, off int64) (int, error) { return o.b.ReadAt(p, off) }
func (o *blobObject) Size() int64                             { return o.d.Size }
func (o *blobObject) Digests() Digests                        { return o.d }
func (o *blobObject) Hint() Hint                              { return o.hint }
