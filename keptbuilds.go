package reassemble

import (
	"context"
	"maps"
	"slices"
	"sync"
)

// maxKeptBuilds bounds the objects of keptBuilds: past it, it starts over.
const maxKeptBuilds = 1 << 20

// keptBuilds is what has been found to build from what is committed, for the ingests after: each
// would read every recipe under each object it meets again. It is only of a store that says
// what changed (PlanChanger), and drops that and all found from it.
type keptBuilds struct {
	mu  sync.Mutex
	c   *buildCheck
	gen Generation // what c was found at, or before
	by  []keptBuild
}

// keptBuild is the object numbered one more than its index in keptBuilds.by, and the numbers of
// the inputs it was found from.
type keptBuild struct {
	h  Hash
	in []int32
}

// among is those of hs that build from what is committed; one left out may only be one this does
// not tell of. Files go missing without the store knowing, so the blobs it stands on are looked at
// again, but for those in whole, which it adds to. count is buildCheck's.
func (k *keptBuilds) among(ctx context.Context, a *Archive, hs []Hash, whole map[Hash]bool, count func(int)) (map[Hash]bool, error) {
	pc, ok := a.root.(PlanChanger)
	if !ok || pc.Uncommitted() {
		return nil, nil
	}
	a = &Archive{archive: a.archive, store: a.root}
	if !k.mu.TryLock() {
		t := TaskOf(ctx)
		t.waitElsewhere(true)
		k.mu.Lock()
		t.waitElsewhere(false)
	}
	defer k.mu.Unlock()
	gen, err := pc.Generation() // before anything is read: what changes meanwhile is dropped next time
	if err != nil {
		return nil, err
	}
	if k.c != nil && gen != k.gen {
		if hs, ok := pc.PlanChanges(k.gen, gen); ok {
			k.drop(hs)
		} else {
			k.c = nil
		}
	}
	if k.c == nil || len(k.by) > maxKeptBuilds {
		k.c, k.by = &buildCheck{ok: map[Hash]int{}, kept: k}, nil
	}
	k.gen = gen
	c := k.c
	c.ctx, c.whole, c.count = ctx, whole, count
	c.seen, c.waits, c.todo = map[Hash]bool{}, map[Hash][]*waitingRecipe{}, nil // what did not build may now
	defer func() { c.ctx, c.whole, c.count, c.seen, c.waits, c.todo = nil, nil, nil, nil, nil, nil }()
	for _, h := range hs { // looked up together
		c.want(h)
	}
	var found []int32
	for _, h := range hs {
		if ok, err := c.builds(a, h); err != nil {
			return nil, err
		} else if ok {
			found = append(found, int32(c.ok[h]))
		}
	}
	blobs := k.under(found, whole)
	damaged, err := a.damaged(ctx, blobs)
	if err != nil {
		return nil, err
	}
	if len(damaged) > 0 {
		k.drop(slices.Collect(maps.Keys(damaged)))
	}
	for _, b := range blobs {
		if !damaged[b] {
			whole[b] = true
		}
	}
	out := make(map[Hash]bool, len(found))
	for _, h := range hs {
		if c.ok[h] > 0 {
			out[h] = true
		}
	}
	return out, nil
}

// note records what h, just numbered, was found from: r's inputs, or nothing.
func (k *keptBuilds) note(h Hash, r *Recipe) {
	b := keptBuild{h: h}
	if r != nil {
		for _, in := range r.Inputs {
			if in.Ref != nil {
				b.in = append(b.in, int32(k.c.ok[in.Ref.ID]))
			}
		}
	}
	k.by = append(k.by, b)
}

// drop forgets hs, and all found from them.
func (k *keptBuilds) drop(hs []Hash) {
	some := false
	for _, h := range hs {
		some = some || k.c.ok[h] > 0
		delete(k.c.ok, h)
	}
	if !some {
		return
	}
	gone := make([]bool, len(k.by)+1)
	for i, b := range k.by { // each after its inputs
		n := i + 1
		if k.c.ok[b.h] != n {
			gone[n] = true // now, or before and since found again
		} else if slices.ContainsFunc(b.in, func(in int32) bool { return gone[in] }) {
			gone[n] = true
			delete(k.c.ok, b.h)
		}
	}
}

// under is what the objects numbered in todo stand on that has no inputs, but for those in not.
func (k *keptBuilds) under(todo []int32, not map[Hash]bool) (out []Hash) {
	seen := make([]bool, len(k.by)+1)
	for len(todo) > 0 {
		n := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if seen[n] {
			continue
		}
		seen[n] = true
		b := k.by[n-1]
		if len(b.in) == 0 && !not[b.h] {
			out = append(out, b.h)
		}
		todo = append(todo, b.in...)
	}
	return out
}
