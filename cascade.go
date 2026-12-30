package reassemble

import (
	"errors"
	"io"
	"slices"
)

// ghost is a task not under way, kept for Chunks to show: one to come, as a build's recipes say,
// or one that has ended. Not changed once made.
type ghost struct {
	id         uint64
	kind, name string
	at         span // in its parent's object; none: all of it
	total      int64
	state      ChunkState // waiting, done, or reused: read, but not built
	m          *chunkMap
	kids       []*ghost
}

const (
	// ghostDepth is how many places deep in its row's object a ghost may be.
	ghostDepth = 16
	// ghostCells bounds the cells of the ghosts at one depth of a row, but for leastGhostCells each.
	ghostCells      = 16384
	leastGhostCells = 16
	maxWholeGhosts  = 4       // over all of one parent, ended
	maxLaidParams   = 4 << 20 // bytes of a recipe's params read only to show what is to come
)

func (s span) len() int64 { return s.end - s.start }

func (p place) span() span { return span{p.off, p.off + p.n} }

func findTotal(t *Task) int64 {
	t.mu.Lock()
	n := t.total
	t.mu.Unlock()
	if m := t.chunks.Load(); m != nil {
		m.mu.Lock()
		n = max(n, m.end)
		m.mu.Unlock()
	}
	return n
}

// isRow is whether t is shown in a row of its own: a top task, or a pass's part. ts.mu is held.
func (ts *tasks) isRow(t *Task) bool {
	p := ts.m[t.parent]
	return p == nil || ts.passPart(t, p)
}

// passPart is whether t, under p, is one of the objects of a pass.
func (ts *tasks) passPart(t, p *Task) bool { return p.parent == 0 && p.name == "" }

// within is how much of its row's object t is over, and how many places deep. ts.mu is held.
func (ts *tasks) within(t *Task) (share float64, depth int) {
	share = 1
	for ; !ts.isRow(t); t = ts.m[t.parent] {
		if t.at.n > 0 {
			depth++
			share *= float64(t.at.n) / float64(max(findTotal(ts.m[t.parent]), t.at.n))
		}
	}
	return share, depth
}

// takeGhost has t, starting under p, take the place of what was shown there, and what is to come
// under that if it is the same.
func (t *Task) takeGhost(p *Task) {
	at := t.at.span()
	p.mu.Lock()
	var was *ghost
	p.ghosts = slices.DeleteFunc(slices.Clone(p.ghosts), func(g *ghost) bool {
		if g.kind == "object" && g.at.len() == 0 && g.state != ChunkWaiting && p.objects > 1 {
			return true // not all p's holds after all, so somewhere unknown in it
		}
		if g.at != at || at.len() == 0 && (g.state != ChunkWaiting || g.name != t.name) {
			return false
		}
		if g.state == ChunkWaiting {
			was = g
		}
		return true
	})
	p.mu.Unlock()
	if was == nil || was.kind != t.kind || was.name != t.name || was.total != t.total {
		return
	}
	t.mu.Lock()
	t.ghosts, t.laid = was.kids, true
	t.mu.Unlock()
	t.chunks.CompareAndSwap(nil, was.m)
}

// remember keeps t, ended, for as long as p, its parent, goes on. share is t's of its row's object.
func (t *Task) remember(p *Task, share float64) {
	t.mu.Lock()
	g := &ghost{id: t.id, kind: t.kind, name: t.name, at: t.at.span(), total: t.total, state: ChunkDone}
	if g.total == 0 {
		g.total = t.done
	}
	m := t.chunks.Load()
	for _, k := range t.ghosts {
		if k.state == ChunkWaiting {
			var front int64
			if t.done >= g.total { // else it may not have been in order
				front = g.total
			}
			if !k.readBy(m, front, g.total) {
				continue
			}
			k = k.reused()
		}
		g.kids = append(g.kids, k)
	}
	t.mu.Unlock()
	if m != nil {
		g.m = m.coarse(cellsFor(share))
		g.total = max(g.total, g.m.end)
	}
	if t.a.tasks.passPart(t, p) {
		g.kids = slices.Clone(g.kids)
		for i, k := range g.kids {
			g.kids[i] = k.shrunk(share)
		}
	}
	whole := g.at.len() == 0
	if whole && g.m == nil && len(g.kids) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, k := range p.ghosts {
		if k.at.len() == 0 && k.state != ChunkWaiting {
			n++
		}
	}
	p.ghosts = append(slices.DeleteFunc(slices.Clone(p.ghosts), func(k *ghost) bool {
		if !whole {
			return k.at == g.at
		}
		drop := k.at.len() == 0 && k.state != ChunkWaiting && n >= maxWholeGhosts
		if drop {
			n--
		}
		return drop
	}), g)
}

// shrunk is g, share of its row's object, with no more of it than that is to have.
func (g *ghost) shrunk(share float64) *ghost {
	c := *g
	if c.m != nil {
		c.m = c.m.coarse(cellsFor(share))
	}
	c.kids = nil
	for _, k := range g.kids {
		of := share
		if k.at.len() > 0 {
			of *= float64(k.at.len()) / float64(max(g.total, k.at.len()))
		}
		if of >= leastShown {
			c.kids = append(c.kids, k.shrunk(of))
		}
	}
	return &c
}

func cellsFor(share float64) int { return max(int(ghostCells*share), leastGhostCells) }

// coarse is m as it is now, of at most n cells.
func (m *chunkMap) coarse(n int) *chunkMap {
	m.mu.Lock()
	defer m.mu.Unlock()
	by := max((len(m.ends)+n-1)/n, 1)
	c := newChunkMap()
	c.segments, c.n, c.end, c.per = m.segments, m.n, m.end, m.per*by
	for i := 0; i < len(m.ends); i += by {
		j := min(i+by, len(m.ends))
		s := m.states[i]
		for _, o := range m.states[i+1 : j] {
			switch {
			case o == s:
			case o >= ChunkDone && s >= ChunkDone:
				s = ChunkDone
			default:
				s = ChunkActive
			}
		}
		c.ends, c.states = append(c.ends, m.ends[j-1]), append(c.states, s)
	}
	return c
}

// passed is whether all of s is finished.
func (m *chunkMap) passed(s span) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	i, _ := slices.BinarySearch(m.ends, s.start+1)
	for ; i < len(m.ends); i++ {
		if m.states[i] < ChunkDone {
			return false
		}
		if m.ends[i] >= s.end {
			return true
		}
	}
	return false
}

// readBy is whether what reads g, a build to come, has all it needs of it: it was not built, but read
// from a cache, say. front is how far that is done in order, of total.
func (g *ghost) readBy(m *chunkMap, front, total int64) bool {
	at := g.at
	if at.len() == 0 {
		at = span{0, total}
	}
	return at.end > 0 && (front >= at.end || m != nil && m.passed(at))
}

// reused is g, to come, once read without being built, nor what is under it.
func (g *ghost) reused() *ghost {
	return &ghost{id: g.id, kind: g.kind, name: g.name, at: g.at, total: g.total, state: ChunkReused}
}

// layGhosts shows under t what its builds of inputs, each at its place in t's object, will do.
func (t *Task) layGhosts(at map[*nodeInput]span) {
	t.mu.Lock()
	laid := t.laid
	t.laid = true
	t.mu.Unlock()
	if laid {
		return
	}
	a := t.a
	a.tasks.mu.Lock()
	share, depth := a.tasks.within(t)
	a.tasks.mu.Unlock()
	total := float64(max(findTotal(t), 1))
	var gs []*ghost
	for in, s := range at {
		in.mu.Lock()
		n := in.n // nil: chosen once it is read
		in.mu.Unlock()
		if g := a.toCome(n, s, share*float64(s.len())/total, depth+1); g != nil {
			gs = append(gs, g)
		}
	}
	t.mu.Lock()
	t.ghosts = append(gs, t.ghosts...)
	t.mu.Unlock()
}

// toCome is the build of n, for at of what reads it, share of its row's object and depth places deep
// in it. nil if it is no build, or too small to show.
func (a *Archive) toCome(n *node, at span, share float64, depth int) *ghost {
	if n == nil || n.recipe == nil || n.op == nil || n.size < a.shownMin() || share < leastShown || depth > ghostDepth {
		return nil
	}
	a.tasks.mu.Lock()
	a.tasks.next++
	g := &ghost{id: a.tasks.next, kind: "build", name: n.recipe.Op, at: at, total: n.size}
	a.tasks.mu.Unlock()
	if at.len() > 0 && at.len() < n.size {
		return g // only part of it is read
	}
	lo, ok := n.op.(Layout)
	if !ok { // what most of it is made from, if from one
		var from *node
		for _, c := range n.inputs {
			if c != nil && (from == nil || c.size > from.size) {
				from = c
			}
		}
		if from != nil && from.size >= n.size/2 {
			if k := a.toCome(from, span{}, share, depth); k != nil {
				g.kids = []*ghost{k}
			}
		}
		return g
	}
	if len(n.recipe.Params) > maxLaidParams {
		return g
	}
	inputs := make([]Input, len(n.inputs))
	for i, in := range n.recipe.Inputs {
		if in.Ref == nil {
			inputs[i] = inlineInput(in.Data)
		} else {
			inputs[i] = unreadInput(in.Ref.Size)
		}
	}
	segs, err := lo.Layout(n.recipe.Params, inputs, n.size)
	if err != nil { // laid out by an input
		return g
	}
	m := newChunkMap()
	m.segments = true
	for _, s := range segs {
		m.addLocked(s.Len)
	}
	g.m = m.coarse(cellsFor(share))
	if depth == ghostDepth {
		return g
	}
	places := make([]span, len(n.inputs))
	var off int64
	for _, s := range segs {
		if s.Input >= 0 {
			if p := &places[s.Input]; p.end == 0 {
				*p = span{off, off + s.Len}
			} else {
				p.end = off + s.Len
			}
		}
		off += s.Len
	}
	for i, p := range places {
		if p.len() > 0 {
			if k := a.toCome(n.inputs[i], p, share*float64(p.len())/float64(n.size), depth+1); k != nil {
				g.kids = append(g.kids, k)
			}
		}
	}
	return g
}

// unreadInput is an input of so many bytes that is not to be built only to show what will be.
type unreadInput int64

var errUnread = errors.New("reassemble: not read")

func (n unreadInput) Size() int64                               { return int64(n) }
func (unreadInput) Open() (io.ReadCloser, error)                { return nil, errUnread }
func (unreadInput) OpenRange(_, _ int64) (io.ReadCloser, error) { return nil, errUnread }
func (unreadInput) ReaderAt() (io.ReaderAt, error)              { return nil, errUnread }
func (unreadInput) Stored() bool                                { return false }
