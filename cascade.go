package reassemble

import (
	"cmp"
	"errors"
	"io"
	"math"
	"slices"
	"sync"
)

// ghost is a task not under way, kept for Chunks to show: one to come, as a build's recipes say,
// or one that has ended. Not changed once made.
type ghost struct {
	id         uint64
	kind, name string
	unit       string // what it counted, if not bytes
	at         span   // in its parent's object; none: all of it
	total      int64
	state      ChunkState // waiting, done, or reused: read, but not built
	m          *chunkMap
	kids       []*ghost
	below      *ToCome // of one to come, what it is
	bare       bool    // of a pass's: only what shows in the pass is kept
}

// count is how many ghosts g is, with those under it.
func (g *ghost) count() int {
	n := 1
	for _, k := range g.kids {
		n += k.count()
	}
	return n
}

// ToCome is a build not begun, as the recipes say, and what it builds: the same one wherever it is needed,
// as a whole image is by each part of it that is made of it. Not changed once made.
type ToCome struct {
	ID    uint64 // among tasks'
	Name  string // the op's
	Total int64
	Ends  []int64 // as TaskChunks', if known
	Kids  []ToComeAt
}

// ToComeAt is a build and, as TaskChunks' At and Len, where in what needs it it goes.
type ToComeAt struct {
	At, Len int64
	Build   *ToCome
}

// toCome is what the builds of a row will do, by recipe: each is laid out once.
type toCome struct {
	mu sync.Mutex
	m  map[toComeKey]*ToCome
}

type toComeKey struct {
	r    *Recipe
	part bool // only part of it is read: what it needs for that is not known
}

func (c *ToCome) at(s span) *ghost {
	g := &ghost{kind: "build", name: c.Name, at: s, total: c.Total, below: c}
	if c.Ends != nil {
		g.m = newChunkMap()
		g.m.segments = true
		var from int64
		for _, end := range c.Ends {
			g.m.addLocked(end - from)
			from = end
		}
	}
	return g
}

const (
	// ghostCells bounds the cells of the ghosts at one depth of a row, but for leastGhostCells each.
	ghostCells      = 16384
	leastGhostCells = 16
	maxWholeGhosts  = 4    // builds over all of one parent, ended: checks, of which there may be any number
	maxPlacedGhosts = 4    // of one kind at one place, ended
	maxPassGhosts   = 8192 // under a pass's ended objects: past it, those longest ended keep only what shows in the pass
	maxToComeCells  = 4096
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

// within is how much of its row's object t is over. ts.mu is held.
func (ts *tasks) within(t *Task) float64 {
	share := 1.
	for ; !ts.isRow(t); t = ts.m[t.parent] {
		if t.at.n > 0 {
			share *= float64(t.at.n) / float64(max(findTotal(ts.m[t.parent]), t.at.n))
		}
	}
	return share
}

// tooSmall is whether t, less than leastShown of its row's object, is left to the chunk of its container
// it is, a container having any number of small members. All builds are shown, and all that has chunks or
// something under it.
func (t *Task) tooSmall(share float64) bool {
	if share >= leastShown || t.kind != "object" || t.chunks.Load() != nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.ghosts) == 0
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
		if g.at == at && at.len() > 0 && g.kind == "read" && t.kind == "read" {
			return true // one of hundreds, maybe: only the last is shown
		}
		if g.at != at || g.state != ChunkWaiting || g.kind != t.kind || at.len() == 0 && g.name != t.name {
			return false
		}
		was = g
		return true
	})
	p.mu.Unlock()
	if was == nil || was.kind != t.kind || was.name != t.name || was.total != t.total {
		return
	}
	if was.below != nil {
		var gs []*ghost
		for _, k := range was.below.Kids {
			gs = append(gs, k.Build.at(span{k.At, k.At + k.Len}))
		}
		t.a.tasks.number(gs)
		t.mu.Lock()
		t.ghosts, t.laid = gs, true
		t.mu.Unlock()
	}
	t.chunks.CompareAndSwap(nil, was.m)
}

// outliver is a task under one that ends first, as a build begun ahead of need may be, and those under it.
type outliver struct {
	t    *Task
	kids []outliver
}

// outlivers are those of t, ending. ts.mu is held.
func (ts *tasks) outlivers(t *Task) (out []outliver) {
	for _, k := range ts.m {
		if k.parent == t.id {
			out = append(out, outliver{k, ts.outlivers(k)})
		}
	}
	return out
}

// asGhost is t as it stays, share its part of its row's object. What outlives it is done as far as it
// needed that.
func (t *Task) asGhost(share float64, outlive []outliver) *ghost {
	t.mu.Lock()
	g := &ghost{id: t.id, kind: t.kind, name: t.name, at: t.at.span(), total: t.total, state: ChunkDone, unit: t.counts()}
	if g.total == 0 {
		g.total = t.done
	}
	m := t.chunks.Load()
	if m == nil && t.behind && g.total > 0 { // shown as one chunk, and so it stays
		m = newChunkMap()
		m.set(m.add(g.total), ChunkDone)
	}
	for _, k := range t.ghosts {
		if k.state == ChunkWaiting { // not needed after all, or read from a cache
			k = k.reused()
		}
		g.kids = append(g.kids, k)
	}
	t.mu.Unlock()
	if m != nil {
		g.m = m.coarse(cellsFor(share))
		g.total = max(g.total, g.m.end)
	}
	for _, o := range outlive {
		of := share
		if o.t.at.n > 0 {
			of *= float64(o.t.at.n) / float64(max(g.total, o.t.at.n))
		}
		o.t.mu.Lock()
		bare := o.t.unit != "bytes" && o.t.at.n == 0 && o.t.chunks.Load() == nil // never shown
		o.t.mu.Unlock()
		if !bare && !o.t.tooSmall(of) {
			g.kids = append(g.kids, o.t.asGhost(of, o.kids))
		}
	}
	return g
}

// counts is what t counts, "" if bytes. t.mu is held.
func (t *Task) counts() string {
	if t.unit == "bytes" {
		return ""
	}
	return t.unit
}

// remember keeps t, ended, for as long as p, its parent, goes on. share is t's of its row's object.
func (t *Task) remember(p *Task, share float64, outlive []outliver) {
	g := t.asGhost(share, outlive)
	of := int64(0) // the pass's size, if p is one
	if t.a.tasks.passPart(t, p) {
		of = findTotal(p)
		g = g.shrunk(share, 0)
	}
	whole := g.at.len() == 0
	if whole && g.m == nil && len(g.kids) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	most := maxPlacedGhosts
	switch {
	case whole && g.kind == "build":
		most = maxWholeGhosts
	case whole:
		most = math.MaxInt
	case g.kind == "read": // as takeGhost
		most = 1
	}
	like := func(k *ghost) bool { return k.kind == g.kind && k.at == g.at && k.state != ChunkWaiting }
	n := 0
	for _, k := range p.ghosts {
		if like(k) {
			n++
		}
	}
	p.ghosts = append(slices.DeleteFunc(slices.Clone(p.ghosts), func(k *ghost) bool {
		drop := like(k) && n >= most
		if drop {
			n--
		}
		return drop
	}), g)
	if of > 0 {
		trimPass(p.ghosts, of)
	}
}

// trimPass takes from gs, the ended objects of a pass of size of, longest ended first, what is under them
// and too little to show in the pass, until no more than maxPassGhosts are.
func trimPass(gs []*ghost, of int64) {
	n := 0
	for _, g := range gs {
		n += g.count()
	}
	for i, g := range gs {
		if n <= maxPassGhosts {
			return
		}
		if g.bare {
			continue
		}
		b := g.shrunk(float64(g.at.len())/float64(max(of, g.at.len())), leastShown)
		b.bare = true
		n -= g.count() - b.count()
		gs[i] = b
	}
}

// shrunk is g, share of its row's object, with no more cells than that is to have, and nothing under
// it that is less than least of that object.
func (g *ghost) shrunk(share, least float64) *ghost {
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
		if of >= least {
			c.kids = append(c.kids, k.shrunk(of, least))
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
	ts := &t.a.tasks
	ts.mu.Lock()
	row := t
	for !ts.isRow(row) {
		row = ts.m[row.parent]
	}
	ts.mu.Unlock()
	var gs []*ghost
	row.toCome.mu.Lock()
	for in, s := range at {
		in.mu.Lock()
		n := in.n // nil: chosen once it is read
		in.mu.Unlock()
		if c := t.a.buildToCome(&row.toCome, n, n != nil && s.len() > 0 && s.len() < n.size); c != nil {
			gs = append(gs, c.at(s))
		}
	}
	row.toCome.mu.Unlock()
	ts.number(gs)
	t.mu.Lock()
	t.ghosts = append(gs, t.ghosts...)
	t.mu.Unlock()
}

func (ts *tasks) number(gs []*ghost) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for _, g := range gs {
		ts.next++
		g.id = ts.next
	}
}

// buildToCome is the build of n, or part of it. nil if it is no build, or too small to be a task.
// known.mu is held.
func (a *Archive) buildToCome(known *toCome, n *node, part bool) *ToCome {
	if n == nil || n.recipe == nil || n.op == nil || n.size < a.shownMin() {
		return nil
	}
	key := toComeKey{n.recipe, part}
	if c := known.m[key]; c != nil {
		return c
	}
	c := &ToCome{Name: n.recipe.Op, Total: n.size}
	a.tasks.mu.Lock()
	a.tasks.next++
	c.ID = a.tasks.next
	a.tasks.mu.Unlock()
	if known.m == nil {
		known.m = map[toComeKey]*ToCome{}
	}
	known.m[key] = c
	if part {
		return c
	}
	lo, ok := n.op.(Layout)
	if !ok { // what most of it is made from, if from one
		var from *node
		for _, k := range n.inputs {
			if k != nil && (from == nil || k.size > from.size) {
				from = k
			}
		}
		if from != nil && from.size >= n.size/2 {
			if k := a.buildToCome(known, from, false); k != nil {
				c.Kids = []ToComeAt{{Build: k}}
			}
		}
		return c
	}
	if len(n.recipe.Params) > maxLaidParams {
		return c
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
		return c
	}
	by := max((len(segs)+maxToComeCells-1)/maxToComeCells, 1)
	places := make([]span, len(n.inputs))
	var off int64
	for i, s := range segs {
		if s.Input >= 0 {
			if p := &places[s.Input]; p.end == 0 {
				*p = span{off, off + s.Len}
			} else {
				p.end = off + s.Len
			}
		}
		off += s.Len
		if (i+1)%by == 0 || i == len(segs)-1 {
			c.Ends = append(c.Ends, off)
		}
	}
	for i, p := range places {
		if p.len() > 0 && n.inputs[i] != nil {
			if k := a.buildToCome(known, n.inputs[i], p.len() < n.inputs[i].size); k != nil {
				c.Kids = append(c.Kids, ToComeAt{p.start, p.len(), k})
			}
		}
	}
	slices.SortFunc(c.Kids, func(x, y ToComeAt) int { return cmp.Compare(x.At, y.At) })
	return c
}

// unreadInput is an input of so many bytes that is not to be built only to show what will be.
type unreadInput int64

var errUnread = errors.New("reassemble: not read")

func (n unreadInput) Size() int64                               { return int64(n) }
func (unreadInput) Open() (io.ReadCloser, error)                { return nil, errUnread }
func (unreadInput) OpenRange(_, _ int64) (io.ReadCloser, error) { return nil, errUnread }
func (unreadInput) ReaderAt() (io.ReaderAt, error)              { return nil, errUnread }
func (unreadInput) Stored() bool                                { return false }
