package reassemble

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

// buildCheck finds what builds from what is stored: an object does if it is a blob, or a
// recipe's every input does. It works up from the blobs, so what needs itself, however long
// the way round, is not found to; and in time linear in the recipes read, where planning
// tries every path through a cycle. Bytes only held in memory do not count.
type buildCheck struct {
	ctx     context.Context
	gone    map[Hash]bool // objects whose blobs are taken as deleted
	given   map[Hash]bool // objects taken as stored
	barred  map[Hash]bool // objects taken as not to be had at all
	dropped map[Hash]bool // recipes, by ID, taken as deleted
	proven  bool          // gone's provisional recipes count: they are about to be settled
	count   func(n int)   // told of recipes read; may be nil
	// looked is told how many objects are looked up, of those known to need it; may be nil.
	looked func(done, of int)
	// base is those of hs that build whatever else c is told, with no need to look under them; may
	// be nil.
	base func(ctx context.Context, hs []Hash) (map[Hash]bool, error)

	ok    map[Hash]int  // what builds, numbered from 1 as found: each from what is numbered below it
	seen  map[Hash]bool // looked up, or in todo
	todo  []Hash
	waits map[Hash][]*waitingRecipe
	n     int // the last number in ok

	kept  *keptBuilds   // to note there what each is found from; may be nil
	whole map[Hash]bool // with kept: blobs seen to be there, not only recorded
}

// waitingRecipe is a recipe with inputs not yet found to build.
type waitingRecipe struct {
	target Hash
	left   int
	r      *Recipe
}

func setOf(hs ...Hash) map[Hash]bool {
	m := make(map[Hash]bool, len(hs))
	for _, h := range hs {
		m[h] = true
	}
	return m
}

// builds reports whether h builds, by what a's store says now of what c has not read yet.
func (c *buildCheck) builds(a *Archive, h Hash) (bool, error) {
	if c.ok == nil {
		c.start()
	}
	c.want(h)
	for c.ok[h] == 0 && len(c.todo) > 0 {
		if c.ctx != nil {
			if err := context.Cause(c.ctx); err != nil {
				return false, err
			}
		}
		n := min(len(c.todo), lookAheadBatch)
		ask := slices.Clone(c.todo[:n])
		c.todo = c.todo[n:]
		if err := c.read(a, ask); err != nil {
			return false, err
		}
		if c.looked != nil {
			c.looked(len(c.seen)-len(c.todo), len(c.seen))
		}
	}
	return c.ok[h] > 0, nil
}

// unbuilt is those of hs that do not build.
func (c *buildCheck) unbuilt(a *Archive, hs []Hash) (bad []Hash, err error) {
	c.start()
	for _, h := range hs {
		c.want(h) // together, for the store to look them up so
	}
	for _, h := range hs {
		if ok, err := c.builds(a, h); err != nil {
			return nil, err
		} else if !ok {
			bad = append(bad, h)
		}
	}
	return bad, nil
}

func (c *buildCheck) start() {
	c.ok, c.seen, c.waits = map[Hash]int{}, map[Hash]bool{}, map[Hash][]*waitingRecipe{}
}

func (c *buildCheck) want(h Hash) {
	if !c.seen[h] && c.ok[h] == 0 {
		c.seen[h] = true
		c.todo = append(c.todo, h)
	}
}

func (c *buildCheck) read(a *Archive, hs []Hash) error {
	if c.base != nil {
		known, err := c.base(c.ctx, hs)
		if err != nil {
			return err
		}
		for h := range known {
			c.found(h, nil)
		}
		if hs = slices.DeleteFunc(hs, func(h Hash) bool { return known[h] }); len(hs) == 0 {
			return nil
		}
	}
	var blobs map[Hash]bool
	recipes := map[Hash][]*Recipe{}
	if pl, ok := a.store.(PlanLookup); ok {
		sizes, rs, err := pl.LookupForPlan(hs)
		if err != nil {
			return err
		}
		blobs, recipes = make(map[Hash]bool, len(sizes)), rs
		for h := range sizes {
			blobs[h] = true
		}
	} else {
		blobs = map[Hash]bool{}
		for _, h := range hs {
			if _, err := a.store.BlobSize(h); err == nil {
				blobs[h] = true
			} else if !errors.Is(err, ErrNotFound) {
				return err
			}
			rs, err := a.store.Recipes(h)
			if err != nil {
				return err
			}
			recipes[h] = rs
		}
	}
	var ask []Hash
	for h := range blobs {
		if !c.gone[h] && !c.barred[h] && !c.given[h] {
			ask = append(ask, h)
		}
	}
	damaged, err := a.damaged(c.ctx, ask)
	if err != nil {
		return err
	}
	for _, h := range hs {
		switch {
		case c.barred[h]:
			continue
		case c.given[h] || blobs[h] && !c.gone[h] && !damaged[h]:
			if c.whole != nil {
				c.whole[h] = true
			}
			c.found(h, nil)
			continue
		}
		if c.count != nil {
			c.count(len(recipes[h]))
		}
		for _, r := range recipes[h] {
			if ok, err := c.usable(a, r, blobs[h]); err != nil {
				return err
			} else if !ok {
				continue
			}
			w := &waitingRecipe{target: h, r: r}
			for _, in := range r.Inputs {
				if in.Ref != nil && c.ok[in.Ref.ID] == 0 {
					w.left++
					c.waits[in.Ref.ID] = append(c.waits[in.Ref.ID], w)
				}
			}
			if w.left == 0 {
				c.found(h, r)
				break
			}
			for _, in := range r.Inputs {
				if in.Ref != nil {
					c.want(in.Ref.ID)
				}
			}
		}
	}
	return nil
}

// usable reports whether r can build its object, a blob too if blob, from its inputs.
func (c *buildCheck) usable(a *Archive, r *Recipe, blob bool) (bool, error) {
	if len(c.dropped) > 0 {
		id, err := r.ID()
		if err != nil {
			return false, err
		}
		if c.dropped[id] {
			return false, nil
		}
	}
	if !(c.proven && c.gone[r.Target.ID]) && a.isProvisional(r, blob) {
		return false, nil
	}
	_, err := a.checkOp(r)
	return err == nil, nil
}

// stands reports whether all c found to build still does, changed being every object whose blob
// or recipes changed since it began. That is each of those by what was found before it, so not
// by itself, some way round; false may only mean that it now builds from something else.
func (c *buildCheck) stands(a *Archive, changed []Hash) (bool, error) {
	hs := slices.DeleteFunc(slices.Clone(changed), func(h Hash) bool { return c.ok[h] == 0 || c.given[h] })
	slices.SortFunc(hs, func(x, y Hash) int { return cmp.Compare(c.ok[x], c.ok[y]) })
	for _, h := range slices.Compact(hs) {
		blob, err := a.storedBlob(h)
		if err != nil {
			return false, err
		}
		if blob && !c.gone[h] {
			continue
		}
		rs, err := a.store.Recipes(h)
		if err != nil {
			return false, err
		}
		built := false
		for _, r := range rs {
			if slices.ContainsFunc(r.Inputs, func(in InputSpec) bool {
				return in.Ref != nil && (c.ok[in.Ref.ID] == 0 || c.ok[in.Ref.ID] >= c.ok[h])
			}) {
				continue
			}
			if built, err = c.usable(a, r, blob); err != nil {
				return false, err
			} else if built {
				break
			}
		}
		if !built {
			return false, nil
		}
	}
	return true, nil
}

// damaged is those of hs that are blobs only by the store's index (BlobChecker).
func (a *Archive) damaged(ctx context.Context, hs []Hash) (map[Hash]bool, error) {
	bc, ok := a.store.(BlobChecker)
	if !ok || len(hs) == 0 {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return bc.DamagedBlobs(ctx, hs)
}

// storedBlob reports whether h is a blob, and not damaged.
func (a *Archive) storedBlob(h Hash) (bool, error) {
	if bc, ok := a.store.(BlobChecker); ok {
		return bc.StoredBlob(h)
	}
	_, err := a.store.BlobSize(h)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// found records that h builds, by r, or nil if stored, and what that completes.
func (c *buildCheck) found(h Hash, r *Recipe) {
	stack := []*waitingRecipe{{target: h, r: r}}
	for len(stack) > 0 {
		by := stack[len(stack)-1]
		h := by.target
		stack = stack[:len(stack)-1]
		if c.ok[h] > 0 {
			continue
		}
		c.n++
		c.ok[h] = c.n
		if c.kept != nil {
			c.kept.note(h, by.r)
		}
		for _, w := range c.waits[h] {
			if w.left--; w.left == 0 {
				stack = append(stack, w)
			}
		}
		delete(c.waits, h)
	}
}

// deletion is what free is to delete of an object.
type deletion struct {
	blob    bool
	recipes []Hash
	why     Reason
	proven  bool // the object's provisional recipe is proven
	// forProof: the bytes were kept only for that, and are destroyed; else they go to trash,
	// as everything else does.
	forProof bool
	// also is another object whose blob is about to go, and stored one about to be stored.
	also, stored *Hash
	ahead        *aheadCheck // that h builds without what goes, if made already
}

// check is a buildCheck of what builds once d of h is deleted.
func (d deletion) check(ctx context.Context, h Hash) *buildCheck {
	c := &buildCheck{ctx: ctx, gone: map[Hash]bool{}, dropped: setOf(d.recipes...), proven: d.proven}
	if d.blob {
		c.gone[h] = true
	}
	if d.also != nil {
		c.gone[*d.also] = true
	}
	if d.stored != nil {
		c.given = setOf(*d.stored)
	}
	return c
}

// aheadCheck is a buildCheck made before the write lock is taken, as it may read hundreds of
// thousands of recipes: with the lock, holds looks only at what was committed since.
type aheadCheck struct {
	c      *buildCheck
	at     Generation
	logged bool // whether the store will say what changed since at
}

// checkAhead has c find whether h builds. a is in no batch: what one has yet to commit is in
// no generation.
func (a *Archive) checkAhead(c *buildCheck, h Hash) (*aheadCheck, bool, error) {
	x := &aheadCheck{c: c}
	x.at, x.logged = a.committed()
	ok, err := c.builds(a, h)
	return x, ok, err
}

// holds is whether what x found does still, a holding the write lock; false may only mean
// that it is not known.
func (x *aheadCheck) holds(a *Archive) (bool, error) {
	pc, ok := a.root.(PlanChanger)
	if !ok || !x.logged {
		return false, nil
	}
	now, ok := a.committed()
	if !ok {
		return false, nil
	}
	changed, ok := pc.PlanChanges(x.at, now)
	if !ok {
		return false, nil
	}
	return x.c.stands(a, changed)
}

// free deletes what d says of h, if h builds without it, and otherwise keeps it all. Any
// other object that needed h's bytes then has them still. Called in a batch, it writes
// first, which takes the write lock, and holds off the batch's checkpoints, which let it go:
// nothing takes away between the check and the deletion what the check stood on.
func (a *Archive) free(ctx context.Context, h Hash, d deletion) (bool, error) {
	defer a.lockFrees()()
	if err := a.store.DropPins(a.now()); err != nil {
		return false, err
	}
	ok := false
	if d.ahead != nil {
		var err error
		if ok, err = d.ahead.holds(a); err != nil {
			return false, err
		}
	}
	if !ok {
		if ok, err := d.check(ctx, h).builds(a, h); err != nil || !ok {
			return false, err
		}
	}
	for _, id := range d.recipes {
		if err := a.trashRecipe(h, id, d.why); err != nil {
			return false, err
		}
	}
	switch {
	case d.blob && d.forProof:
		_, err := a.destroyProven(h)
		return true, err
	case d.blob:
		return true, a.store.TrashBlob(h, d.why)
	}
	return true, nil
}

// trashRecipe is TrashRecipe, its reason ReasonUnproven if the recipe is provisional: what
// says so may be gone by the time it is restored.
func (a *Archive) trashRecipe(target, id Hash, why Reason) error {
	if a.unproven(target, id, true) {
		why = ReasonUnproven
	}
	return a.store.TrashRecipe(target, id, why)
}

// lockFrees holds off other frees of the batch, and its checkpoints, until unlock. Batches
// have a lock each: one waiting for the store's write lock must not hold up the commit of
// the one that has it.
func (a *Archive) lockFrees() (unlock func()) {
	mu := &a.freeMu
	if a.work != nil {
		mu = &a.work.freeMu
	}
	mu.Lock()
	return mu.Unlock
}

// buildsNow reports whether h builds from what is stored now.
func (a *Archive) buildsNow(ctx context.Context, h Hash) (bool, error) {
	return (&buildCheck{ctx: ctx}).builds(a, h)
}

// sessionBuilds is a session's buildCheck. What was found to build still does: whatever is
// deleted since was checked not to be needed (free).
type sessionBuilds struct {
	mu    sync.Mutex
	c     *buildCheck
	whole map[Hash]bool // blobs this session has seen to be there (keptBuilds)
}

// builds reports whether h builds from what is stored, without the object s decomposes if
// that is stored: its blob is to go.
func (s *session) builds(ctx context.Context, a *Archive, h Hash) (bool, error) {
	if !s.barred[h] { // most members are blobs: no need to wait for the others' checks
		if ok, err := a.storedBlob(h); ok || err != nil {
			return ok, err
		}
	}
	b := &s.checked
	b.mu.Lock()
	defer b.mu.Unlock()
	count, end := a.countLate(ctx, h)
	defer end()
	// What is committed is asked of what is kept of the ingests before: an object just decomposed
	// is not, but most of what it is made of may be.
	var base func(context.Context, []Hash) (map[Hash]bool, error)
	if len(s.barred) == 0 {
		if b.whole == nil {
			b.whole = map[Hash]bool{}
		}
		base = func(ctx context.Context, hs []Hash) (map[Hash]bool, error) {
			return a.kept.among(ctx, a, hs, b.whole, count)
		}
	}
	fresh := b.c == nil
	if fresh {
		b.c = &buildCheck{barred: s.barred}
	}
	b.c.ctx, b.c.base, b.c.count = ctx, base, count
	ok, err := b.c.builds(a, h)
	if ok || err != nil || fresh {
		return ok, err
	}
	// What it read may have been stored since.
	b.c = &buildCheck{ctx: ctx, base: base, count: count, barred: s.barred, ok: b.c.ok, n: b.c.n, seen: map[Hash]bool{}, waits: map[Hash][]*waitingRecipe{}}
	return b.c.builds(a, h)
}

// countLateAfter is how long a check goes on before it is a task: most take no time.
var countLateAfter = time.Second

// countLate counts the recipes read to tell whether h builds, as a task once that takes a while.
// Call end when done.
func (a *Archive) countLate(ctx context.Context, h Hash) (count func(n int), end func()) {
	start, read := time.Now(), int64(0)
	var t *Task
	return func(n int) {
			read += int64(n)
			if t == nil && time.Since(start) >= countLateAfter {
				_, t = a.countTask(ctx, "rebuildable", h.String(), "recipes", 0)
				a.late.Add(1)
			}
			t.Set(read, 0)
		}, func() {
			if t != nil {
				t.End()
				a.lateEnd.Store(time.Now().UnixNano())
				a.late.Add(-1)
			}
		}
}

// CheckedAt is when an ingest last ended a check, of over a second, that something stored can be
// rebuilt: now, if one is under way, and zero if none was. One is made at a time, on one core, and
// other ingests wait to make theirs: cores idle meanwhile are not idle for want of files.
func (a *Archive) CheckedAt() time.Time {
	if a.late.Load() > 0 {
		return time.Now()
	}
	if at := a.lateEnd.Load(); at != 0 {
		return time.Unix(0, at)
	}
	return time.Time{}
}

// UnbuildableReport is what Unbuildable found.
type UnbuildableReport struct {
	Objects []Target
	Refs    []UnbuildableRef // by name
}

// UnbuildableRef is a ref that reaches an object that does not build.
type UnbuildableRef struct {
	Name   string
	ID     Hash
	Builds bool // the ref's own object builds, another way
}

// Unbuildable finds every object with recipes but no way to be built from what is stored, by
// the ops registered, and the refs that reach one, through the inputs of any recipe and
// through views, or whose own object is not stored; and every damaged blob (BlobChecker) that
// nothing else builds. It reads the store's index, and no blob: bytes changed at rest are
// Verify's to find. To repair one, ingest a file that holds it again.
func (a *Archive) Unbuildable(ctx context.Context) (UnbuildableReport, error) {
	var rep UnbuildableReport
	ctx, t := a.countTask(ctx, "unbuildable", "store", "recipes", 0)
	defer t.End()
	if err := a.loadProvisional(); err != nil {
		return rep, err
	}
	// Objects are numbered: a store may have millions, in many recipes each.
	num := map[Hash]int32{}
	var hs []Hash
	idx := func(h Hash) int32 {
		i, ok := num[h]
		if !ok {
			i = int32(len(hs))
			num[h] = i
			hs = append(hs, h)
		}
		return i
	}
	var damaged map[Hash]bool
	if bc, ok := a.store.(BlobChecker); ok {
		var err error
		if damaged, err = bc.DamagedBlobs(ctx, nil); err != nil {
			return rep, err
		}
	}
	lost := map[Hash]int64{}
	if err := a.eachBlob(ctx, func(h Hash, size int64) error {
		if damaged[h] {
			lost[h] = size
		} else {
			idx(h)
		}
		return nil
	}); err != nil {
		return rep, err
	}
	blobs := int32(len(hs)) // those numbered below it
	type edge struct{ in, recipe int32 }
	var edges []edge
	var targets, left []int32 // each recipe's; left -1 if its op cannot build it
	sizes := map[int32]int64{}
	for h, size := range lost {
		sizes[idx(h)] = size
	}
	ops := map[string]bool{}
	if err := a.eachSummary(ctx, func(n int64) { t.Set(0, n) }, func(r *RecipeSummary) error {
		t.Add(1)
		usable, known := ops[r.Op]
		if !known {
			if id, err := ParseOpID(r.Op); err == nil {
				_, usable = a.reg.Op(id)
			}
			ops[r.Op] = usable
		}
		n, target := int32(len(targets)), idx(r.Target.ID)
		k := int32(0)
		for _, ref := range r.Refs {
			if ref != nil {
				edges = append(edges, edge{idx(ref.ID), n})
				k++
			}
		}
		if target >= blobs {
			sizes[target] = r.Target.Size
			_, damaged := lost[r.Target.ID]
			usable = usable && !a.unproven(r.Target.ID, r.ID, damaged)
		}
		if !usable {
			k = -1
		}
		targets, left = append(targets, target), append(left, k)
		return nil
	}); err != nil {
		return rep, err
	}
	slices.SortFunc(edges, func(x, y edge) int { return int(x.in) - int(y.in) })
	// users calls fn with each recipe that takes i, once for each time it does.
	users := func(i int32, fn func(recipe int32)) {
		k, _ := slices.BinarySearchFunc(edges, i, func(e edge, i int32) int { return int(e.in) - int(i) })
		for ; k < len(edges) && edges[k].in == i; k++ {
			fn(edges[k].recipe)
		}
	}
	ok := make([]bool, len(hs))
	var stack []int32
	found := func(i int32) {
		if !ok[i] {
			ok[i] = true
			stack = append(stack, i)
		}
	}
	for i := range blobs {
		found(i)
	}
	for r, k := range left {
		if k == 0 {
			found(targets[r])
		}
	}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		users(i, func(r int32) {
			if left[r] > 0 {
				if left[r]--; left[r] == 0 {
					found(targets[r])
				}
			}
		})
	}
	// The blobs and the recipes were not read at one moment, and what was stored or deleted
	// between them may look lost: what does is looked up again.
	again := &buildCheck{ctx: ctx}
	reaches := make([]bool, len(hs))
	mark := func(i int32) {
		if !reaches[i] {
			reaches[i] = true
			stack = append(stack, i)
		}
	}
	for i, size := range sizes {
		if ok[i] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		if b, err := again.builds(a, hs[i]); err != nil {
			return rep, err
		} else if b {
			ok[i] = true
			continue
		}
		if there, err := a.Exists(hs[i]); err != nil {
			return rep, err
		} else if !there { // removed since
			continue
		}
		rep.Objects = append(rep.Objects, Target{ID: hs[i], Size: size})
		mark(i)
	}
	slices.SortFunc(rep.Objects, func(x, y Target) int { return slices.Compare(x.ID[:], y.ID[:]) })
	refs, err := a.store.Refs()
	if err != nil {
		return rep, err
	}
	viewed := map[int32][]int32{}
	if len(rep.Objects) > 0 {
		if err := a.store.ViewRows(func(v View) error {
			if i, known := num[v.ID]; known {
				if of, known := num[v.Of]; known {
					viewed[i] = append(viewed[i], of)
				}
			}
			return nil
		}); err != nil {
			return rep, err
		}
	}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		users(i, func(r int32) { mark(targets[r]) })
		for _, of := range viewed[i] {
			mark(of)
		}
	}
	for name, h := range refs {
		i, known := num[h]
		if known && !reaches[i] {
			continue
		}
		b, err := again.builds(a, h)
		if err != nil {
			return rep, err
		}
		if known || !b {
			rep.Refs = append(rep.Refs, UnbuildableRef{name, h, b})
		}
	}
	slices.SortFunc(rep.Refs, func(x, y UnbuildableRef) int { return strings.Compare(x.Name, y.Name) })
	return rep, nil
}
