package reassemble

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"
)

// RestoreReport says what was brought back from trash.
type RestoreReport struct {
	Blobs, Recipes int
	Bytes          int64     // of the blobs
	Found          int       // copies in trash the store's index had lost
	Damaged        []Trashed // copies not as they were deleted, left in trash
	// Left are recipes left in trash: disproven ones, but of an object asked for, and
	// unproven ones whose object has no bytes to prove them by.
	Left []Trashed
	// Lost are the objects asked for, or missing, that do not build even so.
	Lost []Hash
	// Unreached are objects brought back that no ref reaches, but for what others of them are
	// built from: the next GC moves them to trash again unless a ref is set.
	Unreached []Hash
}

// Restore undoes the deletions of each of hs: its bytes, recipes, views and paths; then those
// of what they are built from or have as views that does not build without. Each copy is checked before it is
// stored, and if it is damaged the one deleted before it is tried. Refs stay as they are.
//
// Cut short, it is done as far as it got: call it again.
func (a *Archive) Restore(ctx context.Context, hs []Hash) (RestoreReport, error) {
	defer a.writing()()
	r, err := a.restorer(ctx)
	if err != nil {
		return r.rep, err
	}
	asked := setOf(hs...)
	c := &buildCheck{ctx: ctx} // of before: what did not build then is brought back whole
	seen := map[Hash]bool{}
	for stack := slices.Clone(hs); len(stack) > 0; {
		h := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[h] {
			continue
		}
		seen[h] = true
		if !asked[h] {
			if ok, err := c.builds(a, h); err != nil {
				return r.rep, err
			} else if ok {
				continue
			}
		}
		if err := r.restore(r.of[h], asked[h]); err != nil {
			return r.rep, err
		}
		rs, err := a.store.Recipes(h)
		if err != nil {
			return r.rep, err
		}
		for _, rec := range rs {
			for _, in := range rec.Inputs {
				if in.Ref != nil {
					stack = append(stack, in.Ref.ID)
				}
			}
		}
		vs, err := a.store.Views(h)
		if err != nil {
			return r.rep, err
		}
		for _, v := range vs {
			stack = append(stack, v.ID)
		}
	}
	return r.finish(hs)
}

// RestoreSince undoes every deletion since t, by the clock it was made by, but those of
// recipes that were disproven.
func (a *Archive) RestoreSince(ctx context.Context, t time.Time) (RestoreReport, error) {
	defer a.writing()()
	r, err := a.restorer(ctx)
	if err != nil {
		return r.rep, err
	}
	var ts []Trashed
	for _, of := range r.of {
		for _, x := range of {
			if !x.At.Before(t) {
				ts = append(ts, x)
			}
		}
	}
	if err := r.restore(ts, false); err != nil {
		return r.rep, err
	}
	return r.finish(nil)
}

// RestoreMissing brings back the bytes of each blob whose file is missing or cut short, from
// trash, where they are if the store's index is older than their deletion: its copy, put
// back.
func (a *Archive) RestoreMissing(ctx context.Context) (RestoreReport, error) {
	defer a.writing()()
	found := 0
	if f, ok := a.store.(TrashFinder); ok {
		var err error
		if found, err = f.FindTrash(ctx); err != nil {
			return RestoreReport{Found: found}, err
		}
	}
	r, err := a.restorer(ctx)
	r.rep.Found = found
	if err != nil {
		return r.rep, err
	}
	var damaged map[Hash]bool
	if bc, ok := a.store.(BlobChecker); ok {
		if damaged, err = bc.DamagedBlobs(ctx, nil); err != nil {
			return r.rep, err
		}
	}
	var hs []Hash
	var ts []Trashed
	for h := range damaged {
		hs = append(hs, h)
		for _, t := range r.of[h] {
			if t.Kind == TrashedBlob {
				ts = append(ts, t)
			}
		}
	}
	slices.SortFunc(hs, func(x, y Hash) int { return bytes.Compare(x[:], y[:]) })
	if err := r.restore(ts, false); err != nil {
		return r.rep, err
	}
	return r.finish(hs)
}

type restorer struct {
	a        *Archive
	ctx      context.Context
	of       map[Hash][]Trashed // by object
	restored map[Hash]bool
	rep      RestoreReport
}

func (a *Archive) restorer(ctx context.Context) (*restorer, error) {
	r := &restorer{a: a, ctx: ctx, of: map[Hash][]Trashed{}, restored: map[Hash]bool{}}
	return r, errors.Join(a.loadProvisional(), a.store.Trash(ctx, func(t Trashed) error {
		r.of[t.Object] = append(r.of[t.Object], t)
		return nil
	}))
}

// restore undoes ts: blobs first, which unproven recipes need, then recipes, then the rest;
// the latest copy of each, or if it is damaged the one before.
func (r *restorer) restore(ts []Trashed, disproven bool) error {
	rank := func(t Trashed) int {
		return slices.Index([]TrashKind{TrashedBlob, TrashedRecipe, TrashedPaths, TrashedViews}, t.Kind)
	}
	ts = slices.Clone(ts)
	slices.SortFunc(ts, func(x, y Trashed) int {
		if d := rank(x) - rank(y); d != 0 {
			return d
		}
		return int(y.Seq - x.Seq)
	})
	_, t := r.a.countTask(r.ctx, "restore", "restoring", "deletions", int64(len(ts)))
	defer t.End()
	type thing struct {
		kind      TrashKind
		h, recipe Hash
	}
	have := map[thing]bool{}
	for _, x := range ts {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		t.Add(1)
		k := thing{x.Kind, x.Object, x.Recipe}
		if have[k] {
			continue
		}
		if x.Why == ReasonDisproven && !disproven {
			r.rep.Left = append(r.rep.Left, x)
			continue
		}
		if _, err := r.a.pin(x.Object); err != nil { // GC in another process
			return err
		}
		did, left, err := r.one(x)
		switch {
		case errors.Is(err, ErrDamaged):
			r.a.logf("%v", err)
			r.rep.Damaged = append(r.rep.Damaged, x)
			continue
		case errors.Is(err, ErrNotFound): // restored by another process, or purged
			continue
		case err != nil:
			return err
		case left:
			r.rep.Left = append(r.rep.Left, x)
			continue
		}
		// Paths and views are of their own each time.
		if x.Kind != TrashedBlob && x.Kind != TrashedRecipe {
			continue
		}
		have[k] = true
		if !did {
			continue
		}
		r.restored[x.Object] = true
		switch x.Kind {
		case TrashedBlob:
			r.rep.Blobs++
			n, err := r.a.store.BlobSize(x.Object)
			if err != nil {
				return err
			}
			r.rep.Bytes += n
		case TrashedRecipe:
			r.rep.Recipes++
		}
	}
	return nil
}

// one undoes x, unless it is a recipe to be left.
func (r *restorer) one(x Trashed) (did, left bool, err error) {
	a := r.a
	if x.Kind != TrashedRecipe || x.Why != ReasonDisproven && x.Why != ReasonUnproven {
		did, err = a.store.Restore(x.Seq)
		return did, false, err
	}
	defer a.objLocks.lock(x.Object)() // against holdSource and settle
	rs, err := a.store.Recipes(x.Object)
	if err != nil {
		return false, false, err
	}
	for _, rec := range rs {
		if id, err := rec.ID(); err != nil || id == x.Recipe {
			return false, false, err // stored again since, and perhaps proven
		}
	}
	ok, err := a.storedBlob(x.Object)
	if err != nil {
		return false, false, err
	}
	a.provMu.Lock()
	was, held := a.prov[x.Object]
	a.provMu.Unlock()
	if !ok || held && was != x.Recipe {
		return false, true, nil
	}
	// The note first, as storeHeld: the recipe is never taken for proven.
	if err := a.store.AddNote(provisionalNote, []string{provisionalValue(x.Object, x.Recipe)}); err != nil {
		return false, false, err
	}
	a.provMu.Lock()
	a.prov[x.Object] = x.Recipe
	a.provMu.Unlock()
	did, err = a.store.Restore(x.Seq)
	if did && !held {
		if n, err := a.store.BlobSize(x.Object); err == nil {
			a.provHeld.Add(n)
		}
	}
	return did, false, err
}

// finish fills in what of hs is lost, and what was restored in vain.
func (r *restorer) finish(hs []Hash) (RestoreReport, error) {
	c := &buildCheck{ctx: r.ctx}
	for _, h := range hs {
		if ok, err := c.builds(r.a, h); err != nil {
			return r.rep, err
		} else if !ok {
			r.rep.Lost = append(r.rep.Lost, h)
		}
	}
	if len(r.restored) == 0 {
		return r.rep, nil
	}
	inputs, err := r.a.inputGraph(r.ctx)
	if err != nil {
		return r.rep, err
	}
	live, err := r.a.reached(r.ctx, inputs, nil, func(c RefChange) (bool, error) { return c.Kept, nil })
	if err != nil {
		return r.rep, err
	}
	var un []Hash
	for h := range r.restored {
		if !live[h] {
			un = append(un, h)
		}
	}
	slices.SortFunc(un, func(x, y Hash) int { return bytes.Compare(x[:], y[:]) })
	// Those nothing else of them reaches; of objects that reach each other, the first.
	covered := map[Hash]bool{}
	reach := func(from Hash) {
		seen := map[Hash]bool{from: true}
		for stack := slices.Clone(inputs[from]); len(stack) > 0; {
			h := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if !seen[h] && !covered[h] {
				seen[h], covered[h] = true, true
				stack = append(stack, inputs[h]...)
			}
		}
	}
	for _, h := range un {
		if !covered[h] {
			reach(h)
		}
	}
	for _, h := range un {
		if !covered[h] {
			r.rep.Unreached = append(r.rep.Unreached, h)
		}
	}
	return r.rep, nil
}

// inputGraph is each object's inputs, by any of its recipes, and its views.
func (a *Archive) inputGraph(ctx context.Context) (map[Hash][]Hash, error) {
	g := newRecipeGraph(false)
	if err := a.eachSummary(ctx, func(int64) {}, func(r *RecipeSummary) error {
		g.add(r, nil)
		return nil
	}); err != nil {
		return nil, err
	}
	return g.inputs, a.store.ViewRows(func(v View) error {
		g.inputs[v.Of] = append(g.inputs[v.Of], v.ID)
		return nil
	})
}
