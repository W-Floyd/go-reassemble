package reassemble

import (
	"bytes"
	"context"
)

// GCReport says what garbage collection changed, or with DryRun would change.
type GCReport struct {
	Thinned      int   // objects that lost a dominated recipe
	Pruned       int   // dominated recipes dropped
	Swept        int   // objects no ref reaches, removed
	SweptRecipes int   // their recipes
	Freed        int64 // bytes of their blobs
}

// GCOptions chooses what GC does.
type GCOptions struct {
	PruneRecipes bool // also drop dominated recipes, before sweeping
	DryRun       bool // report, change nothing
}

// GC removes every object no ref reaches: its blob, its recipes, and what the store indexes
// about it. What work in progress has pinned (Store.Pin) counts as reached: an ingest's
// objects until it ends and its ref is set, an object open for reading, in this process or
// another. An object is reached from a ref through every input of every recipe it has, and
// through its views, so
// whatever can build a reached object stays, whichever recipe a read would choose. Removing
// only what nothing reached cannot leave a reached object unbuildable, so nothing is rebuilt
// to check. A store with no refs is collected to empty: ingest without one is deliberate.
//
// With PruneRecipes, dominated recipes are dropped first, since an input only they used is
// then unreached too.
func (a *Archive) GC(ctx context.Context, opts GCOptions) (GCReport, error) {
	var rep GCReport
	dropped := map[Hash]bool{}
	if opts.PruneRecipes {
		if err := a.pruneRecipes(ctx, opts.DryRun, dropped, &rep); err != nil {
			return rep, err
		}
	}
	return rep, a.sweep(ctx, opts.DryRun, dropped, &rep)
}

// pruneRecipes drops, for each object with more than one recipe, every recipe another
// strictly dominates: one whose referenced inputs are a subset of the dropped recipe's and
// whose estimated build cost is no higher (equal recipes broken by ID, so one survives). The
// survivor needs no input the dropped recipe did not, so it builds the object whenever the
// dropped one could and the object stays buildable; it was verified when stored and its op is
// frozen, so nothing is rebuilt. A recipe whose op is not registered is never dropped and
// never dominates: a consumer may register it again, and its cost is unknown until then.
// Dropped IDs go in dropped, so a dry run's sweep can leave them out too.
func (a *Archive) pruneRecipes(ctx context.Context, dry bool, dropped map[Hash]bool, rep *GCReport) error {
	// AllRecipes' callback must not write while it reads, so gather the targets first.
	var targets []Hash
	seen := map[Hash]bool{}
	err := a.store.AllRecipes(func(r *Recipe) error {
		if h := r.Target.ID; !seen[h] {
			seen[h] = true
			targets = append(targets, h)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, h := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		rs, err := a.store.Recipes(h)
		if err != nil {
			return err
		}
		if len(rs) < 2 {
			continue
		}
		cand, err := a.costRecipes(rs)
		if err != nil {
			return err
		}
		var drop []Hash
		for _, b := range cand {
			for _, d := range cand {
				if d.id != b.id && dominates(d, b) {
					drop = append(drop, b.id)
					break
				}
			}
		}
		if len(drop) == 0 {
			continue
		}
		rep.Thinned++
		rep.Pruned += len(drop)
		for _, id := range drop {
			dropped[id] = true
		}
		if dry {
			continue
		}
		err = a.batch(func(a *Archive) error {
			for _, id := range drop {
				if err := a.store.DeleteRecipe(h, id); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// sweep removes what no ref or pin reaches, recipes in dropped not counting as reaching
// anything. It reads the recipe graph first, then, in the batch that deletes, the refs and
// pins and what is stored: work that pins an object and then checks it exists (pin) either
// pinned it before the batch, which keeps it, or finds it gone after. A recipe or blob
// stored since the graph was read is pinned, with its inputs, by whoever stored it.
func (a *Archive) sweep(ctx context.Context, dry bool, dropped map[Hash]bool, rep *GCReport) error {
	type recipeID struct{ target, id Hash }
	var recipes []recipeID
	inputs := map[Hash][]Hash{}
	err := a.store.AllRecipes(func(r *Recipe) error {
		id, err := r.ID()
		if err != nil {
			return err
		}
		if dropped[id] {
			return nil
		}
		h := r.Target.ID
		recipes = append(recipes, recipeID{h, id})
		for _, in := range r.Inputs {
			if in.Ref != nil {
				inputs[h] = append(inputs[h], in.Ref.ID)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := a.store.ViewRows(func(v View) error {
		inputs[v.Of] = append(inputs[v.Of], v.ID)
		return nil
	}); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	collect := func(a *Archive) error {
		now := a.now()
		if !dry {
			// First, so the batch holds the write lock for the reads below (see Batch).
			if err := a.store.DropPins(now); err != nil {
				return err
			}
		}
		refs, err := a.store.Refs()
		if err != nil {
			return err
		}
		pinned, err := a.store.Pinned(now)
		if err != nil {
			return err
		}
		live := map[Hash]bool{}
		stack := pinned
		for _, h := range refs {
			stack = append(stack, h)
		}
		for len(stack) > 0 {
			h := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if live[h] {
				continue
			}
			live[h] = true
			stack = append(stack, inputs[h]...)
		}
		gone := map[Hash]bool{}
		var deadRecipes []recipeID
		for _, r := range recipes {
			if !live[r.target] {
				deadRecipes = append(deadRecipes, r)
				gone[r.target] = true
			}
		}
		var deadBlobs []Hash
		if err := a.store.Blobs(func(h Hash, size int64) error {
			if !live[h] {
				deadBlobs = append(deadBlobs, h)
				gone[h] = true
				rep.Freed += size
			}
			return nil
		}); err != nil {
			return err
		}
		rep.Swept, rep.SweptRecipes = len(gone), len(deadRecipes)
		if dry || len(gone) == 0 {
			return nil
		}
		for _, r := range deadRecipes {
			if err := a.store.DeleteRecipe(r.target, r.id); err != nil {
				return err
			}
		}
		for _, h := range deadBlobs {
			a.logf("%s: unreferenced, deleted", h)
			if err := a.store.DeleteBlob(h); err != nil {
				return err
			}
		}
		hs := make([]Hash, 0, len(gone))
		for h := range gone {
			hs = append(hs, h)
		}
		return a.store.Forget(hs)
	}
	if dry {
		return collect(a)
	}
	return a.batch(collect)
}

// costedRecipe is a recipe reduced to what domination compares: its ID, its estimated build
// cost (inputs included), and the set of objects it references.
type costedRecipe struct {
	id     Hash
	cost   float64
	inputs map[Hash]bool
}

// costRecipes keeps only the plannable recipes: one whose op is unregistered or whose inputs
// are not all buildable is left out, so it is never dropped and cannot dominate.
func (a *Archive) costRecipes(rs []*Recipe) ([]costedRecipe, error) {
	p := a.planner()
	var out []costedRecipe
	for _, r := range rs {
		id, err := r.ID()
		if err != nil {
			return nil, err
		}
		n, err := p.planRecipe(r)
		if err != nil {
			continue
		}
		ins := map[Hash]bool{}
		for _, in := range r.Inputs {
			if in.Ref != nil {
				ins[in.Ref.ID] = true
			}
		}
		out = append(out, costedRecipe{id, n.cost, ins})
	}
	return out, nil
}

// dominates reports whether d strictly dominates b: d needs no input b does not, costs no
// more, and is better on some axis (fewer inputs or lower cost) or, when the two are equal,
// has the smaller ID. The relation is a strict partial order, so a recipe nothing dominates
// always remains to build the object.
func dominates(d, b costedRecipe) bool {
	if d.cost > b.cost || !subset(d.inputs, b.inputs) {
		return false
	}
	if len(d.inputs) < len(b.inputs) || d.cost < b.cost {
		return true
	}
	return bytes.Compare(d.id[:], b.id[:]) < 0
}

func subset(a, b map[Hash]bool) bool {
	if len(a) > len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}
