package reassemble

import (
	"bytes"
	"context"
	"slices"
	"time"
)

// GCReport says what garbage collection changed, or with DryRun would change.
type GCReport struct {
	Thinned      int   // objects that lost a recipe, dominated or superseded
	Pruned       int   // dominated recipes dropped
	Superseded   int   // superseded recipes dropped
	Swept        int   // objects no ref reaches, removed
	SweptRecipes int   // their recipes
	Trashed      int64 // bytes of their blobs
	Held         int   // objects no ref reaches, but a pin does: a later GC may sweep them
}

// GCOptions chooses what GC does.
type GCOptions struct {
	PruneRecipes bool // also drop dominated recipes, before sweeping
	// PruneSuperseded also drops, before sweeping, recipes an older version of an analyzer
	// gave where a newer version's is proven, pack's deltas of what an analyzer has since
	// decomposed, and what only they used.
	PruneSuperseded bool
	DryRun          bool // report, change nothing
	// Older has this GC keep what refs named until they were moved or deleted only if that is
	// less than so long ago, whatever the store's Retention, which it goes by if nil.
	Older *time.Duration
}

// keeps is whether GC by older, GCOptions.Older, takes what c moved from for reached.
func (c RefChange) keeps(older *time.Duration) bool {
	if older != nil {
		return c.Age < *older
	}
	return c.Kept
}

// GC moves every object no ref reaches to trash, its blob and its recipes, and deletes what the
// store indexes about it: its space comes back when it is purged. What work in progress has pinned (Store.Pin) counts as reached: an ingest's
// objects until it ends and its ref is set, an object open for reading, in this process or
// another. So does what a ref named until it was moved or deleted, for the store's Retention
// (Store.RefLog), or opts.Older. An object is reached from a ref through every input of every recipe it has, and
// through its views, so
// whatever can build a reached object stays, whichever recipe a read would choose. Removing
// only what nothing reached cannot leave a reached object unbuildable, so nothing is rebuilt
// to check. A store with no refs is collected to empty: ingest without one is deliberate.
//
// With PruneRecipes, dominated recipes are dropped first, since an input only they used is
// then unreached too; with PruneSuperseded, superseded ones.
func (a *Archive) GC(ctx context.Context, opts GCOptions) (GCReport, error) {
	var rep GCReport
	// Its stages are its subtasks, each counted.
	ctx, t := a.countTask(ctx, "gc", "store", "stages", 0)
	defer t.End()
	dropped := map[Hash]bool{}
	if opts.PruneRecipes || opts.PruneSuperseded {
		if err := a.pruneRecipes(ctx, opts, dropped, &rep); err != nil {
			return rep, err
		}
	}
	if err := a.sweep(ctx, opts, dropped, &rep); err != nil || opts.DryRun {
		return rep, err
	}
	return rep, a.sweepCopies()
}

// pruneRecipes drops, for each object with more than one recipe, every recipe another
// strictly dominates: one whose referenced inputs are a subset of the dropped recipe's and
// whose estimated build cost is no higher (equal recipes broken by ID, so one survives). The
// survivor needs no input the dropped recipe did not, so it builds the object whenever the
// dropped one could and the object stays buildable; it was verified when stored and its op is
// frozen, so nothing is rebuilt. A recipe whose op is not registered is never dropped and
// never dominates: a consumer may register it again, and its cost is unknown until then.
// Nor does one by an older version of the analyzer that gave the other: rescan would only
// add that again. That is with opts.PruneRecipes; with PruneSuperseded, it drops what
// superseded returns.
// Dropped IDs go in dropped, so a dry run's sweep can leave them out too.
func (a *Archive) pruneRecipes(ctx context.Context, opts GCOptions, dropped map[Hash]bool, rep *GCReport) error {
	// The walk must not write, so gather the targets first: those with a recipe to spare.
	var targets []Hash
	recipes := map[Hash]int{}
	err := a.eachSummary(ctx, func(int64) {}, func(r *RecipeSummary) error {
		h := r.Target.ID
		if recipes[h]++; recipes[h] == 2 {
			targets = append(targets, h)
		}
		return nil
	})
	if err != nil {
		return err
	}
	_, t := a.countTask(ctx, "gc", "pruning", "objects", int64(len(targets)))
	defer t.End()
	for i, h := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		t.Set(int64(i), 0)
		rs, err := a.store.Recipes(h)
		if err != nil {
			return err
		}
		if len(rs) < 2 {
			continue
		}
		var drop []Hash
		superseded := 0
		if opts.PruneSuperseded {
			if drop, err = a.superseded(ctx, h, rs); err != nil {
				return err
			}
			superseded = len(drop)
		}
		if opts.PruneRecipes {
			cand, err := a.costRecipes(rs)
			if err != nil {
				return err
			}
			cand = slices.DeleteFunc(cand, func(c costedRecipe) bool { return slices.Contains(drop, c.id) })
			for _, b := range cand {
				if slices.ContainsFunc(cand, func(d costedRecipe) bool {
					return d.id != b.id && !supersedes(b.r, d.r) && dominates(d, b)
				}) {
					drop = append(drop, b.id)
				}
			}
		}
		if len(drop) == 0 {
			continue
		}
		if !opts.DryRun {
			freed := false
			if err := a.batch(func(a *Archive) (err error) {
				freed, err = a.free(ctx, h, deletion{recipes: drop, why: ReasonPruned})
				return err
			}); err != nil {
				return err
			}
			if !freed { // what the rest build from has changed since they were compared
				a.logf("%s: keeping its recipes: it does not build without them", h)
				continue
			}
		}
		rep.Thinned++
		rep.Superseded += superseded
		rep.Pruned += len(drop) - superseded
		for _, id := range drop {
			dropped[id] = true
		}
	}
	t.Set(int64(len(targets)), 0)
	return nil
}

// superseded is the IDs of those of rs, h's recipes, that a later version of their analyzer, or
// for pack's delta any analyzer, replaces with a recipe that is proven, names files if they do,
// and builds h, whose bytes some of its inputs may be ranges of, without them. The latest version's is what must: one
// between is itself superseded. A provisional recipe, or one whose op is not registered, stays.
func (a *Archive) superseded(ctx context.Context, h Hash, rs []*Recipe) ([]Hash, error) {
	var out []Hash
	builds := map[*Recipe]bool{}
	for _, o := range rs {
		if _, err := a.checkOp(o); err != nil || a.isProvisional(o, true) {
			continue
		}
		names, _ := namesFiles(o)
		for _, r := range rs {
			if !supersedes(r, o) && !outdatesDelta(r, o) || slices.ContainsFunc(rs, func(x *Recipe) bool { return supersedes(x, r) }) || a.isProvisional(r, true) {
				continue
			}
			if now, _ := namesFiles(r); names && !now {
				continue
			}
			ok, tried := builds[r]
			if !tried {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				p := a.plannerFor(ctx)
				p.path[h] = true // no input of r's may be built from h
				_, err := p.planRecipe(r)
				ok = err == nil
				builds[r] = ok
			}
			if !ok {
				continue
			}
			id, err := o.ID()
			if err != nil {
				return nil, err
			}
			out = append(out, id)
			break
		}
	}
	return out, nil
}

// outdatesDelta reports whether o is pack's delta of what r, an analyzer's, decomposes: made while
// that was a blob, it takes its space beside r's inputs, which stay.
func outdatesDelta(r, o *Recipe) bool {
	if r.Meta == nil || o.Meta == nil || o.Meta.Analyzer != metaDelta && o.Meta.Analyzer != metaChunks {
		return false
	}
	_, err := ParseOpID(r.Meta.Analyzer)
	return err == nil
}

// recipeGraph is what a sweep reads of the recipes: each one's target, and its ID for a sweep
// that deletes, and each object's inputs.
type recipeGraph struct {
	ids     bool
	targets []Hash
	recipes []Hash // IDs, if ids
	inputs  map[Hash][]Hash
	large   []Hash // targets that may have alias journals, if ids
	at      Generation
	known   bool // at is the store's before the recipes were read
}

func newRecipeGraph(ids bool) *recipeGraph {
	return &recipeGraph{ids: ids, inputs: map[Hash][]Hash{}}
}

// add adds r, unless its ID is in dropped.
func (g *recipeGraph) add(r *RecipeSummary, dropped map[Hash]bool) {
	if dropped[r.ID] {
		return
	}
	if g.ids {
		g.recipes = append(g.recipes, r.ID)
		if r.Target.Size >= aliasCheckpointFrom {
			g.large = append(g.large, r.Target.ID)
		}
	}
	h := r.Target.ID
	g.targets = append(g.targets, h)
	for _, ref := range r.Refs {
		if ref != nil {
			g.inputs[h] = append(g.inputs[h], ref.ID)
		}
	}
}

// listsEmpty reports whether an object of live lists an empty file, which no input is, or
// whether that is not known yet.
func (a *Archive) listsEmpty(live map[Hash]bool) (bool, error) {
	mi, ok := a.store.(MemberIndex)
	if !ok {
		return false, nil
	}
	if done, err := mi.MembersComplete(); err != nil || !done {
		return true, err
	}
	ms, err := mi.MembershipsOf(a.id.Sum(nil))
	return slices.ContainsFunc(ms, func(m Membership) bool { return live[m.Container] }), err
}

// reached is every object that refs, what refs logged for which keeps is true named, or roots reach
// through inputs.
func (a *Archive) reached(ctx context.Context, inputs map[Hash][]Hash, roots []Hash, keeps func(RefChange) (bool, error)) (map[Hash]bool, error) {
	refs, err := a.store.Refs()
	if err != nil {
		return nil, err
	}
	moved, err := a.store.RefLog()
	if err != nil {
		return nil, err
	}
	stack := slices.Clone(roots)
	for _, h := range refs {
		stack = append(stack, h)
	}
	for _, c := range moved {
		if ok, err := keeps(c); err != nil {
			return nil, err
		} else if ok {
			stack = append(stack, c.Old)
		}
	}
	live := map[Hash]bool{}
	return live, reachFrom(ctx, live, inputs, stack)
}

// reachFrom adds to live what stack, which it uses up, reaches through inputs.
func reachFrom(ctx context.Context, live map[Hash]bool, inputs map[Hash][]Hash, stack []Hash) error {
	for n := 0; len(stack) > 0; n++ {
		if n%(1<<16) == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		h := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if live[h] {
			continue
		}
		live[h] = true
		stack = append(stack, inputs[h]...)
	}
	return nil
}

// readGraph reads g afresh, under a task of ctx's.
func (a *Archive) readGraph(ctx context.Context, ids bool, dropped map[Hash]bool) (*recipeGraph, error) {
	g := newRecipeGraph(ids)
	g.at, g.known = a.committed()
	_, t := a.countTask(ctx, "gc", "reading recipes", "recipes", 0)
	defer t.End()
	return g, a.eachSummary(ctx, func(n int64) { t.Set(0, n) }, func(r *RecipeSummary) error {
		t.Add(1)
		g.add(r, dropped)
		return nil
	})
}

// committed is the generation of the store as others see it, whatever batch a writes in; ok
// is false of a store that does not say.
func (a *Archive) committed() (gen Generation, ok bool) {
	if s, is := a.root.(Generationer); is {
		gen, err := s.Generation()
		return gen, err == nil
	}
	return gen, false
}

// current reports whether the store's blobs and recipes are those g was read from. It stays
// so while a holds the write lock.
func (g *recipeGraph) current(a *Archive) bool {
	at, ok := a.committed()
	return ok && g.known && at == g.at
}

// sweep removes what no ref or pin reaches, recipes in dropped not counting as reaching
// anything.
func (a *Archive) sweep(ctx context.Context, opts GCOptions, dropped map[Hash]bool, rep *GCReport) error {
	g, err := a.readGraph(ctx, !opts.DryRun, dropped)
	if err != nil {
		return err
	}
	return a.sweepGraph(ctx, opts.DryRun, opts.Older, g, dropped, rep)
}

// sweepGraph is sweep from the recipe graph, read first, and again if the store has changed
// by the time the batch that deletes has the write lock: an object stored meanwhile may have
// its ref, and its pins be gone. In that batch it reads the refs, views and pins and what is
// stored: work that pins an object and then checks it exists (pin) either pinned it before
// the batch, which keeps it, or finds it gone after.
func (a *Archive) sweepGraph(ctx context.Context, dry bool, older *time.Duration, g *recipeGraph, dropped map[Hash]bool, rep *GCReport) error {
	gone := map[Hash]bool{}
	collect := func(a *Archive) error {
		now := a.now()
		if !dry {
			// First, so the batch holds the write lock for the reads below (see Batch).
			if err := a.store.DropPins(now); err != nil {
				return err
			}
			if !g.current(a) {
				var err error
				if g, err = a.readGraph(ctx, true, dropped); err != nil {
					return err
				}
			}
		}
		inputs := g.inputs
		if err := a.store.ViewRows(func(v View) error {
			inputs[v.Of] = append(inputs[v.Of], v.ID)
			return nil
		}); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		pinned, err := a.store.Pinned(now)
		if err != nil {
			return err
		}
		live, err := a.reached(ctx, inputs, nil, func(c RefChange) (bool, error) { return c.keeps(older), nil })
		if err != nil {
			return err
		}
		byRef := len(live)
		if err := reachFrom(ctx, live, inputs, pinned); err != nil {
			return err
		}
		rep.Held = len(live) - byRef
		if empty := a.id.Sum(nil); !live[empty] {
			if live[empty], err = a.listsEmpty(live); err != nil {
				return err
			}
		}
		var deadRecipes []int // into g's
		for i, h := range g.targets {
			if !live[h] {
				deadRecipes = append(deadRecipes, i)
				gone[h] = true
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		var deadBlobs []Hash
		_, bt := a.countTask(ctx, "gc", "listing blobs", "blobs", 0)
		defer bt.End()
		if err := a.eachBlob(ctx, func(h Hash, size int64) error {
			bt.Add(1)
			if !live[h] {
				deadBlobs = append(deadBlobs, h)
				gone[h] = true
				if size >= aliasCheckpointFrom {
					g.large = append(g.large, h)
				}
				rep.Trashed += size
			}
			return nil
		}); err != nil {
			return err
		}
		rep.Swept, rep.SweptRecipes = len(gone), len(deadRecipes)
		if dry || len(gone) == 0 {
			return nil
		}
		_, dt := a.countTask(ctx, "gc", "deleting", "objects", int64(len(deadRecipes)+len(deadBlobs)))
		defer dt.End()
		for _, i := range deadRecipes {
			if err := a.trashRecipe(g.targets[i], g.recipes[i], ReasonGC); err != nil {
				return err
			}
			dt.Add(1)
		}
		for _, h := range deadBlobs {
			a.logf("%s: unreferenced, moved to trash", h)
			if err := a.store.TrashBlob(h, ReasonGC); err != nil {
				return err
			}
			dt.Add(1)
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
	if err := a.batch(collect); err != nil {
		rep.Swept, rep.SweptRecipes, rep.Trashed, rep.Held = 0, 0, 0, 0 // rolled back
		return err
	}
	for _, h := range g.large {
		if gone[h] {
			a.removeAliasJournals(h)
		}
	}
	return nil
}

// costedRecipe is a recipe reduced to what domination compares: its ID, its estimated build
// cost (inputs included), and the set of objects it references.
type costedRecipe struct {
	r      *Recipe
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
		out = append(out, costedRecipe{r, id, n.cost, ins})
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
