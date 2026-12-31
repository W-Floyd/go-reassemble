package reassemble

import (
	"cmp"
	"context"
	"slices"
	"sync"
)

// checks shows the builds that prove the provisional recipes under an object, each at its place in it.
type checks struct {
	t  *Task
	at map[*node]span
	m  *chunkMap

	mu     sync.Mutex
	waits  []int // of each chunk, the checks over it not done
	sum    int64 // of the sizes of all
	proven int64 // of those done
}

// startChecks starts the task of checking all in levels, under n.
func (a *Archive) startChecks(ctx context.Context, n *node, levels [][]*node) (context.Context, *checks) {
	c := &checks{at: placesIn(n, slices.Concat(levels...)), m: newChunkMap()}
	ends := []int64{n.size}
	for _, s := range c.at {
		ends = append(ends, s.start, s.end)
	}
	slices.Sort(ends)
	for _, end := range slices.Compact(ends) {
		if end > 0 {
			c.m.add(end - c.m.end)
		}
	}
	c.waits = make([]int, len(c.m.ends))
	of := 0
	for _, ns := range levels {
		for _, k := range ns {
			of++
			c.sum += k.size
			c.each(k, func(i int) { c.waits[i]++ })
		}
	}
	for i, w := range c.waits {
		if w == 0 {
			c.m.set(i, ChunkReused) // proven before
		}
	}
	ctx, c.t = a.withTask(ctx, "proving", n.hash.String(), n.size)
	c.t.setChunks(c.m)
	c.t.mu.Lock()
	c.t.toCheck = of
	c.t.mu.Unlock()
	c.t.setRefresh(func() { c.refresh(n.size) })
	return ctx, c
}

// each calls fn with each chunk k is over.
func (c *checks) each(k *node, fn func(i int)) {
	s, ok := c.at[k]
	if !ok || c.m.per != 1 {
		return
	}
	i, _ := slices.BinarySearch(c.m.ends, s.start+1)
	for ; i < len(c.m.ends) && c.m.ends[i] <= s.end; i++ {
		fn(i)
	}
}

// start is ctx for the check of k.
func (c *checks) start(ctx context.Context, k *node) context.Context {
	c.each(k, func(i int) { c.m.set(i, ChunkActive) })
	s := c.at[k]
	return placeIn(ctx, s.start, s.len())
}

func (c *checks) done(k *node) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.proven += k.size
	c.each(k, func(i int) {
		if c.waits[i]--; c.waits[i] == 0 {
			c.m.set(i, ChunkDone)
		}
	})
	c.t.mu.Lock()
	c.t.checked++
	c.t.mu.Unlock()
}

// refresh counts what the checks have built, as a share of size.
func (c *checks) refresh(size int64) {
	c.mu.Lock()
	got := c.proven
	c.mu.Unlock()
	ts := &c.t.a.tasks
	ts.mu.Lock()
	for _, k := range ts.m {
		if k.parent == c.t.id {
			k.mu.Lock()
			got += min(k.done, k.total)
			k.mu.Unlock()
		}
	}
	ts.mu.Unlock()
	if c.sum > 0 {
		c.t.raise(int64(min(float64(got)/float64(c.sum), 1) * float64(size)))
	}
}

// laid says that n bytes of an object from off on are, or go to make, len bytes of another from at on.
type laid struct{ off, n, at, len int64 }

// maxLaid bounds the places kept of an object, the largest.
const maxLaid = 64

// placesIn is where in top's object each of want, nodes under it, goes: all it makes there, or the largest
// part of that if it is mostly apart. It is exact through a Layout. The inputs of any other op are taken to
// make its output one after another, each as much of it as it is of them.
func placesIn(top *node, want []*node) map[*node]span {
	leads := map[*node]bool{} // to one of want, or is one
	for _, n := range want {
		leads[n] = true
	}
	seen := map[*node]bool{}
	var order []*node // each after all under it
	var walk func(n *node)
	walk = func(n *node) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		for _, in := range n.inputs {
			walk(in)
			if in != nil && leads[in] {
				leads[n] = true
			}
		}
		if leads[n] {
			order = append(order, n)
		}
	}
	walk(top)
	places := map[*node][]laid{top: {{0, top.size, 0, top.size}}}
	for _, n := range slices.Backward(order) {
		ps := places[n]
		if len(ps) > maxLaid {
			slices.SortFunc(ps, func(x, y laid) int { return cmp.Compare(y.len, x.len) })
			ps = ps[:maxLaid]
			places[n] = ps
		}
		if !slices.ContainsFunc(n.inputs, func(in *node) bool { return in != nil && leads[in] }) {
			continue
		}
		var at int64
		for _, s := range madeOf(n) {
			if s.Input >= 0 && s.Len > 0 && n.inputs[s.Input] != nil && leads[n.inputs[s.Input]] {
				in := n.inputs[s.Input]
				of := in.size // of a Layout's input, s.Len of it from s.Off on
				if s.Off >= 0 {
					of = s.Len
				}
				for _, p := range ps {
					from, to := max(at, p.off), min(at+s.Len, p.off+p.n)
					if from >= to {
						continue
					}
					q := laid{max(s.Off, 0) + scale(from-at, s.Len, of), scale(to-from, s.Len, of), p.at + scale(from-p.off, p.n, p.len), scale(to-from, p.n, p.len)}
					if q.n > 0 && q.len > 0 {
						places[in] = append(places[in], q)
					}
				}
			}
			at += s.Len
		}
	}
	out := map[*node]span{}
	for _, n := range want {
		var all, most span
		var sum int64
		for i, p := range places[n] {
			s := span{p.at, p.at + p.len}
			if i == 0 {
				all = s
			}
			all = span{min(all.start, s.start), max(all.end, s.end)}
			if sum += p.len; s.len() > most.len() {
				most = s
			}
		}
		if sum < all.len()/2 {
			all = most
		}
		if all.len() > 0 {
			out[n] = all
		}
	}
	return out
}

// scale is v of of as so much of by.
func scale(v, of, by int64) int64 {
	if of == by {
		return v
	}
	return int64(float64(v) * float64(by) / float64(of))
}

// madeOf is n's output in order, by input: ranges of them, or, Off negative, all of one made into so much.
func madeOf(n *node) []Segment {
	if lo, ok := n.op.(Layout); ok && len(n.recipe.Params) <= maxLaidParams {
		inputs := make([]Input, len(n.inputs))
		for i, in := range n.recipe.Inputs {
			if in.Ref == nil {
				inputs[i] = inlineInput(in.Data)
			} else {
				inputs[i] = unreadInput(in.Ref.Size)
			}
		}
		if segs, err := lo.Layout(n.recipe.Params, inputs, n.size); err == nil {
			return segs
		} // else laid out by an input
	}
	var sum, was, at int64
	for _, in := range n.inputs {
		if in != nil {
			sum += in.size
		}
	}
	var out []Segment
	for i, in := range n.inputs {
		if in == nil || in.size == 0 {
			continue
		}
		at += in.size
		end := scale(at, sum, n.size)
		out = append(out, Segment{int64(i), -1, end - was})
		was = end
	}
	return out
}
