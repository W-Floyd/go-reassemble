package reassemble

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sync/errgroup"
)

// RescanReport says what a rescan changed.
type RescanReport struct {
	Tried, Decomposed int
	Skipped           int   // objects every analyzer had already left opaque
	Revised           int   // decomposed objects a newer analyzer version gave a recipe
	Freed             int64 // bytes of blobs deleted because a recipe now builds them
}

// Rescan offers stored objects to the analyzers again. It opens every blob, largest first,
// so objects stored before an analyzer existed are decomposed; a blob whose new recipe
// verifies is deleted, unless WithKeepBlobs. It then builds and re-analyzes decomposed objects
// whose recipe came from an older version of an analyzer that still accepts them, and blobs
// pack replaced with deltas, adding the new recipe beside the old. Each object gets the hint its container recorded for it. Nothing is
// opened again until an analyzer that has not tried it is registered, its version rises, or a
// Fingerprinter's fingerprint changes.
func (a *Archive) Rescan(ctx context.Context) (RescanReport, error) {
	defer a.writing()()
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
		if an := r.Meta.Analyzer; an == metaDelta || an == metaChunks {
			// No analyzer's: a blob pack replaced, opaque to those that tried it.
			tgt[r.Target.ID] = r.Target
		}
		for _, e := range r.Meta.Entries {
			if in := r.Inputs[e.Input]; in.Ref != nil {
				hints[in.Ref.ID] = Hint{Path: e.Path, Kind: e.Kind, Group: containerGroup(r)}
			}
		}
		if id, err := ParseOpID(r.Meta.Analyzer); err == nil {
			h := r.Target.ID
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
	var todo []blob
	for _, b := range blobs {
		if rs, err := a.store.Recipes(b.h); err != nil {
			return rep, err
		} else if len(rs) > 0 {
			continue // kept on purpose beside a recipe
		}
		tried, err := a.store.Tried(b.h, hints[b.h].Kind)
		if err != nil {
			return rep, err
		}
		if slices.Contains(tried, rawKey) || !slices.ContainsFunc(ans.keys, func(k string) bool { return !slices.Contains(tried, k) }) {
			rep.Skipped++
			continue
		}
		todo = append(todo, b)
	}
	var mu sync.Mutex
	sizes := map[Hash]int64{}
	for _, b := range todo {
		sizes[b.h] = b.size
	}
	err = concurrently(ctx, a, "rescanning", todo, func(b blob) Hash { return b.h }, sizes, func(a *Archive, b blob, prog *progress, pool *idlePool) error {
		if rs, err := a.store.Recipes(b.h); err != nil || len(rs) > 0 {
			return err // decomposed earlier in this rescan, inside another
		}
		s := a.newSession(ans)
		s.idle = pool
		ok, err := a.rescanBlob(ctx, b.h, hints[b.h], s, prog)
		if err != nil {
			return err
		}
		prog.mix.outcome(b.h, ok)
		mu.Lock()
		defer mu.Unlock()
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
	if err := a.rescanBuilt(ctx, ans, prov, tgt, hints, &rep); err != nil {
		return rep, err
	}
	return rep, nil
}

// rescanBuilt re-analyzes each decomposed object with the analyzers whose version now
// exceeds the one that gave it a recipe, so a later analyzer version decomposes what an
// earlier one left in the residue; and each packed blob (in tgt, not prov) with the analyzers
// that have not tried it, as Rescan does a blob. The object is built from what it already has,
// and any recipe proposed is added beside the old; the planner and gc -prune-recipes decide
// what the new recipe frees. Nothing is built until an analyzer has not already tried it, so a
// settled store does no work.
func (a *Archive) rescanBuilt(ctx context.Context, ans analyzers, prov map[Hash]map[string]int, tgt map[Hash]Target, hints map[Hash]Hint, rep *RescanReport) error {
	type cand struct {
		h    Hash
		size int64
	}
	var cands []cand
	for h, t := range tgt {
		cands = append(cands, cand{h, t.Size})
	}
	slices.SortFunc(cands, func(x, y cand) int { return cmp.Compare(y.size, x.size) })

	type job struct {
		h   Hash
		sub analyzers
	}
	var todo []job
	for _, c := range cands {
		have := prov[c.h]
		tried, err := a.store.Tried(c.h, hints[c.h].Kind)
		if err != nil {
			return err
		}
		// Decomposed: only the analyzers whose version beats the recipe's, the same name.
		// Packed: every analyzer. Either way, not already tried.
		var sub analyzers
		for i, an := range ans.list {
			id := an.ID()
			v, ok := have[id.Name]
			if (have == nil || ok && id.Version > v) && !slices.Contains(tried, ans.keys[i]) {
				sub.list = append(sub.list, an)
				sub.keys = append(sub.keys, ans.keys[i])
			}
		}
		switch {
		case have == nil && (len(sub.list) == 0 || slices.Contains(tried, rawKey)):
			rep.Skipped++
		case have == nil:
			// Its children are new: every analyzer, as for a blob. decompose skips those
			// that tried the object itself.
			todo = append(todo, job{c.h, ans})
		case len(sub.list) > 0:
			todo = append(todo, job{c.h, sub})
		}
	}
	var mu sync.Mutex
	sizes := map[Hash]int64{}
	for _, j := range todo {
		sizes[j.h] = tgt[j.h].Size
	}
	return concurrently(ctx, a, "revising", todo, func(j job) Hash { return j.h }, sizes, func(a *Archive, j job, prog *progress, pool *idlePool) error {
		ok, err := a.reanalyze(ctx, j.h, tgt[j.h], hints[j.h], j.sub, prog, pool)
		if err != nil {
			return err
		}
		prog.mix.outcome(j.h, ok)
		mu.Lock()
		defer mu.Unlock()
		switch packed := prov[j.h] == nil; {
		case packed:
			rep.Tried++
			if ok {
				rep.Decomposed++
			}
		case ok:
			rep.Revised++
		}
		return nil
	})
}

// concurrently runs fn on items, in the order given, a.jobs at a time in one batch per
// group: a batch holds the store to itself, so separate ones would run one after another,
// and a commit per group keeps an interrupted rescan's work. With WithIngestAliases, the
// objects a group stores get their aliases as ingest's do, read while they are at hand.
func concurrently[T any](ctx context.Context, a *Archive, verb string, items []T, id func(T) Hash, sizes map[Hash]int64, fn func(*Archive, T, *progress, *idlePool) error) error {
	if len(items) == 0 {
		return ctx.Err()
	}
	ids := make([]Hash, len(items))
	for i, it := range items {
		ids[i] = id(it)
	}
	prog := newProgress(a, verb, ids, sizes)
	prog.mix = newMixEstimator(ids, a.jobs, sizes)
	prog.estimate = prog.mix.estimate
	defer prog.stop()
	for len(items) > 0 {
		group := items[:min(a.jobs, len(items))]
		items = items[len(group):]
		err := a.batch(func(a *Archive) (err error) {
			stop := a.checkpoints()
			defer func() {
				if cerr := stop(); err == nil {
					err = cerr
				}
			}()
			actx, cancel := context.WithCancel(ctx)
			defer cancel()
			pool, err := a.startIdle(actx, verb)
			if err != nil {
				return err
			}
			g, gctx := errgroup.WithContext(ctx)
			for _, it := range group {
				g.Go(func() error {
					if err := gctx.Err(); err != nil {
						return err
					}
					prog.begin(id(it))
					prog.mix.begin(id(it))
					defer prog.end(id(it))
					defer prog.mix.end(id(it))
					return fn(a, it, prog, pool)
				})
			}
			err = g.Wait()
			if err != nil {
				cancel()
			}
			if pool != nil {
				pool.ownWorkEnded()
				a.gateIngestEnded()
				pool.finish(nil, nil)
			}
			return err
		})
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}

// reanalyze builds object h from what is stored and offers it to sub's analyzers, adding any
// recipe they propose beside the ones it already has.
func (a *Archive) reanalyze(ctx context.Context, h Hash, target Target, hint Hint, sub analyzers, prog *progress, pool *idlePool) (bool, error) {
	f, err := a.store.CreateTemp()
	if err != nil {
		return false, err
	}
	defer f.Discard()
	if err := a.Build(ctx, h, f); err != nil {
		return false, err
	}
	obj := &tempObject{prog.readerAt(h, f), target.Digests(), hint}
	s := a.newSession(sub)
	s.idle = pool
	return a.decompose(ctx, obj, 0, s, &ancestors{h: h})
}

type tempObject struct {
	f    io.ReaderAt
	d    Digests
	hint Hint
}

func (o *tempObject) ReadAt(p []byte, off int64) (int, error) { return o.f.ReadAt(p, off) }
func (o *tempObject) Size() int64                             { return o.d.Size }
func (o *tempObject) Digests() Digests                        { return o.d }
func (o *tempObject) Hint() Hint                              { return o.hint }

// rescanBlob decomposes blob h in session s.
func (a *Archive) rescanBlob(ctx context.Context, h Hash, hint Hint, s *session, prog *progress) (bool, error) {
	bl, err := a.store.OpenBlob(h)
	if err != nil {
		return false, err
	}
	defer bl.Close()
	// A recipe for it is checked against h, so bytes changed at rest are not named h.
	obj := &blobObject{prog.readerAt(h, bl), Digests{h, bl.Size()}, hint}
	return a.decompose(ctx, obj, 0, s, &ancestors{h: h})
}

type blobObject struct {
	b    io.ReaderAt
	d    Digests
	hint Hint
}

func (o *blobObject) ReadAt(p []byte, off int64) (int, error) { return o.b.ReadAt(p, off) }
func (o *blobObject) Size() int64                             { return o.d.Size }
func (o *blobObject) Digests() Digests                        { return o.d }
func (o *blobObject) Hint() Hint                              { return o.hint }

// Redo offers every object analyzer (a name, or name@version) decomposed to the registered
// analyzer of that name again, and replaces its recipes by that analyzer with the one it
// proposes now: what a recipe's form gains (an index its ranges read by) reaches objects
// stored before. The object is built from what it has; one the analyzer no longer
// decomposes keeps its recipes. Tried counts the objects offered, Revised those replaced.
func (a *Archive) Redo(ctx context.Context, analyzer string) (RescanReport, error) {
	defer a.writing()()
	name, _, _ := strings.Cut(analyzer, "@")
	var sub analyzers
	ans := a.analyzers()
	for i, an := range ans.list {
		if an.ID().Name == name {
			sub.list = append(sub.list, an)
			sub.keys = append(sub.keys, ans.keys[i])
		}
	}
	if len(sub.list) == 0 {
		return RescanReport{}, fmt.Errorf("reassemble: no analyzer %q registered", name)
	}
	matches := func(an string) bool { return strings.HasPrefix(an, name+"@") }
	hints := map[Hash]Hint{}
	tgt := map[Hash]Target{}
	if err := a.store.AllRecipes(func(r *Recipe) error {
		if r.Meta == nil {
			return nil
		}
		for _, e := range r.Meta.Entries {
			if in := r.Inputs[e.Input]; in.Ref != nil {
				hints[in.Ref.ID] = Hint{Path: e.Path, Kind: e.Kind, Group: containerGroup(r)}
			}
		}
		if matches(r.Meta.Analyzer) {
			tgt[r.Target.ID] = r.Target
		}
		return nil
	}); err != nil {
		return RescanReport{}, err
	}
	var todo []Hash
	sizes := map[Hash]int64{}
	for h, t := range tgt {
		todo = append(todo, h)
		sizes[h] = t.Size
	}
	slices.SortFunc(todo, func(x, y Hash) int { return cmp.Compare(sizes[y], sizes[x]) })
	var rep RescanReport
	var mu sync.Mutex
	err := concurrently(ctx, a, "redoing", todo, func(h Hash) Hash { return h }, sizes, func(a *Archive, h Hash, prog *progress, pool *idlePool) error {
		old, err := a.recipesBy(h, matches)
		if err != nil {
			return err
		}
		ok, err := a.reanalyze(ctx, h, tgt[h], hints[h], sub, prog, pool)
		if err != nil {
			return err
		}
		prog.mix.outcome(h, ok)
		replaced := false
		if ok {
			now, err := a.recipesBy(h, matches)
			if err != nil {
				return err
			}
			fresh := false
			for id := range now {
				fresh = fresh || !old[id]
			}
			for id := range old {
				if fresh { // a new one beside it: the old goes
					if err := a.store.DeleteRecipe(h, id); err != nil {
						return err
					}
					replaced = true
				}
			}
		}
		mu.Lock()
		defer mu.Unlock()
		rep.Tried++
		if replaced {
			rep.Revised++
		}
		return nil
	})
	return rep, err
}

// recipesBy is the ids of h's recipes whose analyzer matches.
func (a *Archive) recipesBy(h Hash, matches func(string) bool) (map[Hash]bool, error) {
	rs, err := a.store.Recipes(h)
	if err != nil {
		return nil, err
	}
	out := map[Hash]bool{}
	for _, r := range rs {
		if r.Meta != nil && matches(r.Meta.Analyzer) {
			id, err := r.ID()
			if err != nil {
				return nil, err
			}
			out[id] = true
		}
	}
	return out, nil
}

// containerGroup is the Hint.Group of the members of r's object, as rescan offers them.
func containerGroup(r *Recipe) string { return "c" + r.Target.ID.String() }
