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
	Skipped           int   // blobs every analyzer had already left opaque
	Revised           int   // decomposed objects a newer analyzer version gave a recipe
	Freed             int64 // bytes of blobs deleted because a recipe now builds them
}

// Rescan offers stored objects to the analyzers again. It opens every blob, largest first,
// so objects stored before an analyzer existed are decomposed; a blob whose new recipe
// verifies is deleted, unless WithKeepBlobs. It then re-analyzes decomposed objects whose
// recipe came from an older version of an analyzer that still accepts them, adding the new
// recipe beside the old. Each object gets the hint its container recorded for it. Nothing is
// opened again until an analyzer that has not tried it is registered, its version rises, or a
// Fingerprinter's fingerprint changes.
func (a *Archive) Rescan(ctx context.Context) (RescanReport, error) {
	ans := a.analyzers()
	hints := map[Hash]Hint{}
	// prov maps a decomposed object to the highest version of each analyzer that gave it a
	// recipe, so a newer version registered now can be offered it. tgt carries the full
	// digests to re-open it by.
	prov := map[Hash]map[string]int{}
	tgt := map[Hash]Target{}
	err := a.store.AllRecipes(func(r *Recipe) error {
		if r.Meta == nil {
			return nil
		}
		for _, e := range r.Meta.Entries {
			if in := r.Inputs[e.Input]; in.Ref != nil {
				hints[in.Ref.SHA256] = Hint{Path: e.Path, Kind: e.Kind}
			}
		}
		if id, err := ParseOpID(r.Meta.Analyzer); err == nil {
			h := r.Target.SHA256
			if prov[h] == nil {
				prov[h] = map[string]int{}
				tgt[h] = r.Target
			}
			if id.Version > prov[h][id.Name] {
				prov[h][id.Name] = id.Version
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
		tried, err := a.store.Tried(b.h, hints[b.h].Kind)
		if err != nil {
			return rep, err
		}
		if slices.Contains(tried, rawKey) || !slices.ContainsFunc(ans.keys, func(k string) bool { return !slices.Contains(tried, k) }) {
			rep.Skipped++
			continue
		}
		err = a.batch(func() error {
			ok, err := a.rescanBlob(ctx, b.h, hints[b.h], a.newSession(ans))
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
	if err := a.rescanVersions(ctx, ans, prov, tgt, hints, &rep); err != nil {
		return rep, err
	}
	return rep, nil
}

// rescanVersions re-analyzes each decomposed object with the analyzers whose version now
// exceeds the one that gave it a recipe, so a later analyzer version decomposes what an
// earlier one left in the residue. The object is built from what it already has, offered only
// to those newer versions, and any recipe they propose is added beside the old; the planner
// and gc -prune-recipes decide what the new recipe frees. Nothing is built until a newer
// version exists and has not already been tried, so a settled store does no work.
func (a *Archive) rescanVersions(ctx context.Context, ans analyzers, prov map[Hash]map[string]int, tgt map[Hash]Target, hints map[Hash]Hint, rep *RescanReport) error {
	type cand struct {
		h    Hash
		size int64
	}
	var cands []cand
	for h, t := range tgt {
		cands = append(cands, cand{h, t.Size})
	}
	slices.SortFunc(cands, func(x, y cand) int { return cmp.Compare(y.size, x.size) })

	for _, c := range cands {
		if err := ctx.Err(); err != nil {
			return err
		}
		have := prov[c.h]
		kind := hints[c.h].Kind
		tried, err := a.store.Tried(c.h, kind)
		if err != nil {
			return err
		}
		// Only the analyzers whose version beats the recipe's, the same name, not already tried.
		var sub analyzers
		for i, an := range ans.list {
			id := an.ID()
			if v, ok := have[id.Name]; ok && id.Version > v && !slices.Contains(tried, ans.keys[i]) {
				sub.list = append(sub.list, an)
				sub.keys = append(sub.keys, ans.keys[i])
			}
		}
		if len(sub.list) == 0 {
			continue
		}
		err = a.batch(func() error {
			ok, err := a.reanalyze(ctx, c.h, tgt[c.h], hints[c.h], sub)
			if err != nil || !ok {
				return err
			}
			rep.Revised++
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// reanalyze builds object h from what is stored and offers it to sub's analyzers, adding any
// recipe they propose beside the ones it already has.
func (a *Archive) reanalyze(ctx context.Context, h Hash, target Target, hint Hint, sub analyzers) (bool, error) {
	f, err := a.store.CreateTemp()
	if err != nil {
		return false, err
	}
	defer f.Discard()
	if err := a.Build(ctx, h, f); err != nil {
		return false, err
	}
	obj := &tempObject{f, target.Digests(), hint}
	return a.decompose(ctx, obj, 0, a.newSession(sub), &ancestors{h: h})
}

type tempObject struct {
	f    TempFile
	d    Digests
	hint Hint
}

func (o *tempObject) ReadAt(p []byte, off int64) (int, error) { return o.f.ReadAt(p, off) }
func (o *tempObject) Size() int64                             { return o.d.Size }
func (o *tempObject) Digests() Digests                        { return o.d }
func (o *tempObject) Hint() Hint                              { return o.hint }

// rescanBlob decomposes blob h in session s.
func (a *Archive) rescanBlob(ctx context.Context, h Hash, hint Hint, s *session) (bool, error) {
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
	return a.decompose(ctx, obj, 0, s, &ancestors{h: h})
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
