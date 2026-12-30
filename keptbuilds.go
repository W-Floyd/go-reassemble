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

// builds reports whether h builds from what is committed; false may only mean that this does not
// tell. Files go missing without the store knowing, so the blobs it stands on are looked at
// again, but for those in whole, which it adds to.
func (k *keptBuilds) builds(ctx context.Context, a *Archive, h Hash, whole map[Hash]bool) (bool, error) {
	pc, ok := a.root.(PlanChanger)
	if !ok || pc.Uncommitted() {
		return false, nil
	}
	a = &Archive{archive: a.archive, store: a.root}
	k.mu.Lock()
	defer k.mu.Unlock()
	gen, err := pc.Generation() // before anything is read: what changes meanwhile is dropped next time
	if err != nil {
		return false, err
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
	c.ctx, c.whole = ctx, whole
	c.seen, c.waits, c.todo = map[Hash]bool{}, map[Hash][]*waitingRecipe{}, nil // what did not build may now
	defer func() { c.ctx, c.whole, c.seen, c.waits, c.todo = nil, nil, nil, nil, nil }()
	if ok, err := c.builds(a, h); !ok || err != nil {
		return false, err
	}
	blobs := k.under(c.ok[h], whole)
	damaged, err := a.damaged(ctx, blobs)
	if err != nil {
		return false, err
	}
	if len(damaged) > 0 {
		k.drop(slices.Collect(maps.Keys(damaged)))
		return false, nil
	}
	for _, b := range blobs {
		whole[b] = true
	}
	return true, nil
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

// under is what object n stands on that has no inputs, but for those in not.
func (k *keptBuilds) under(n int, not map[Hash]bool) (out []Hash) {
	seen := make([]bool, len(k.by)+1)
	for todo := []int32{int32(n)}; len(todo) > 0; {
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
