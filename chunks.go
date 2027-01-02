package reassemble

import (
	"cmp"
	"context"
	"io"
	"slices"
	"sync"
	"sync/atomic"
)

// ChunkState is how far a chunk of a task's object has got: from ChunkDone on, it is finished.
type ChunkState uint8

const (
	ChunkWaiting ChunkState = iota
	ChunkQueued             // read, and new: to be ingested
	ChunkActive             // or, of several shown as one, some are done
	ChunkDone
	ChunkReused // stored already
)

// TaskChunks is how far each chunk of a task's object has got: a delta's windows, a
// container's files and what is between them, a joined file's parts, a build's segments. A task
// with none known is there for where it lies in another's, or for those under it: it has no Ends.
type TaskChunks struct {
	ID         uint64 // the task's
	Op         uint64 // the one of Status's Ops it is under
	Kind, Name string
	Unit       string // what it counts, if not bytes
	// Under is the task it is part of, 0 for Op's own, and At and Len the bytes of that one's
	// object it is over: all of them if Len is 0.
	Under   uint64
	At, Len int64
	// State is waiting for a build to come, as the recipes say, reused for one that was not needed, what
	// it makes being at hand, or no more of it read, and done for a task that has ended under one still going: all but
	// small members of a container.
	State ChunkState
	// Below is, of a build to come, what it is, and so what is to come under it.
	Below *ToCome
	// Total is the object's bytes (or how many a task that counts is to do, each a byte), if known: more than the last of Ends while its chunks
	// are still being found, unless its container says where they are (Foreteller).
	Total int64
	// Version changes whenever Ends, States or State do, or Total with no Ends.
	Version uint64
	// Per is how many chunks each of States is: 1, unless there are more than MaxChunks.
	Per    int
	Ends   []int64 // the offset each ends at
	States []ChunkState
	// Front is how far a build, verify or join has written, in order, what is before it of a chunk under way
	// being done; or with no Ends how much is done, in what the task counts, which may be of no known Total. It changes without Version.
	Front int64
	// Of a delta's windows alone: the size of its base, Name; where in it each chunk's window
	// is; and how many bytes each chunk's delta took, -1 until it is done.
	BaseSize int64
	Windows  []ChunkWindow
	Kept     []int64
	// Of a pack's blobs alone: what became of each cell's.
	Packed []PackedCell
}

// ChunkWindow is the range of a delta's base one chunk is diffed against.
type ChunkWindow struct {
	Off, Len int64
	// Anchors is how many places the chunk and the base share put it there. 0: none, and it is
	// a guess, by how far into its object the chunk is.
	Anchors int
}

// MaxChunks is the most States a TaskChunks has. A power of 2.
const MaxChunks = 1 << 16

// chunkMap is a task's chunks. The methods of a nil one do nothing.
type chunkMap struct {
	segments bool        // of layChunks, or a joined file's parts
	files    bool        // of ShowFiles
	anyOrder atomic.Bool // the segments are not done one after another: there is no Front

	mu      sync.Mutex
	version uint64
	n, per  int // chunks added, and how many a cell is
	end     int64
	ends    []int64
	states  []ChunkState
	// left is how many of each cell's chunks are not finished, with chunkMade set if one was
	// done, not reused. nil while per is 1.
	left []uint32
	// ahead is where chunks not added yet are thought to end. While per is 1.
	ahead []int64

	baseSize int64
	windows  []ChunkWindow // not changed once set
	kept     []int64

	packed []PackedCell // nil until the first is
}

const chunkMade = 1 << 31

// chunkMaps counts those made: one that replaces another has no version of its.
var chunkMaps atomic.Uint64

func newChunkMap() *chunkMap { return &chunkMap{per: 1, version: chunkMaps.Add(1) << 32} }

const maxForetold = 1 << 12 // sent again as each chunk is added

// foretell says where chunks to be added will end, about.
func (m *chunkMap) foretell(ends []int64) {
	by := (len(ends) + maxForetold - 1) / maxForetold
	m.mu.Lock()
	defer m.mu.Unlock()
	last := m.end
	for i, end := range ends {
		if (i+1)%by == 0 && end > last || i == len(ends)-1 && end > last {
			m.ahead = append(m.ahead, end)
			last = end
		}
	}
	m.version++
}

// add adds a chunk of n bytes, waiting, and returns its index.
func (m *chunkMap) add(n int64) int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.addLocked(n)
}

func (m *chunkMap) addLocked(n int64) int {
	i := m.n
	if i == MaxChunks*m.per {
		m.merge()
	}
	m.n++
	m.end += n
	m.version++
	for len(m.ahead) > 0 && m.ahead[0] <= m.end {
		m.ahead = m.ahead[1:]
	}
	c := i / m.per
	if c == len(m.ends) {
		m.ends = append(m.ends, m.end)
		m.states = append(m.states, ChunkWaiting)
		if m.left != nil {
			m.left = append(m.left, 1)
		}
		return i
	}
	m.ends[c] = m.end
	m.left[c]++
	if m.states[c] != ChunkWaiting {
		m.states[c] = ChunkActive
	}
	return i
}

// against says which windows of a base of size bytes the chunks, all added, are diffed
// against, and by how many anchors.
func (m *chunkMap) against(size int64, wins [][][2]int, by []int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.per > 1 {
		return
	}
	m.baseSize = size
	m.windows, m.kept = make([]ChunkWindow, len(wins)), make([]int64, len(wins))
	for i, w := range wins {
		off := w[0][0]
		m.windows[i] = ChunkWindow{int64(off), int64(w[len(w)-1][1] - off), by[i]}
		m.kept[i] = -1
	}
	m.version++
}

// keep says chunk i is done, its delta n bytes.
func (m *chunkMap) keep(i int, n int64) {
	m.mu.Lock()
	if m.kept != nil {
		m.kept[i] = n
	}
	m.mu.Unlock()
	m.set(i, ChunkDone)
}

// pack adds what became of chunk i, a blob of a pack.
func (m *chunkMap) pack(i int, c PackedCell) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.packed == nil {
		m.packed = make([]PackedCell, len(m.ends))
	}
	m.packed[i/m.per].add(c)
	m.version++
}

// merge makes each two cells one. There is an even number, each full.
func (m *chunkMap) merge() {
	if m.left == nil {
		m.left = make([]uint32, len(m.states))
		for i, s := range m.states {
			switch s {
			case ChunkDone:
				m.left[i] = chunkMade
			case ChunkWaiting, ChunkQueued, ChunkActive:
				m.left[i] = 1
			}
		}
	}
	k := len(m.ends) / 2
	for i := range k {
		x, y := 2*i, 2*i+1
		m.ends[i] = m.ends[y]
		if m.packed != nil {
			c := m.packed[x]
			c.add(m.packed[y])
			m.packed[i] = c
		}
		m.left[i] = m.left[x]&^chunkMade + m.left[y]&^chunkMade | (m.left[x]|m.left[y])&chunkMade
		switch {
		case m.left[i]&^chunkMade == 0:
			m.states[i] = m.finished(i)
		case m.states[x] == m.states[y]:
			m.states[i] = m.states[x]
		default:
			m.states[i] = ChunkActive
		}
	}
	m.ends, m.states, m.left = m.ends[:k], m.states[:k], m.left[:k]
	if m.packed != nil {
		m.packed = m.packed[:k]
	}
	m.per *= 2
}

func (m *chunkMap) finished(c int) ChunkState {
	if m.left[c]&chunkMade != 0 {
		return ChunkDone
	}
	return ChunkReused
}

// set says chunk i is s. One is finished (done or reused) once, and stays so.
func (m *chunkMap) set(i int, s ChunkState) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := i / m.per
	if m.left != nil {
		if s >= ChunkDone {
			m.left[c]--
			if s == ChunkDone {
				m.left[c] |= chunkMade
			}
			if s = ChunkActive; m.left[c]&^chunkMade == 0 {
				s = m.finished(c)
			}
		}
	}
	if m.states[c] != s {
		m.states[c] = s
		m.version++
	}
}

// queue says chunk i, under way, is read and to be ingested. One of several shown as one stays: others
// may be under way.
func (m *chunkMap) queue(i int) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.per == 1 && m.states[i] == ChunkActive {
		m.states[i] = ChunkQueued
		m.version++
	}
}

// setChunks gives t chunks to show.
func (t *Task) setChunks(m *chunkMap) {
	if t != nil {
		t.chunks.Store(m)
	}
}

// layChunks shows segs as the chunks of the task ctx carries, if they are the whole of what it
// is over: those of an input too small for a task of its own are not.
func layChunks(ctx context.Context, n int, size func(i int) int64) *chunkMap {
	t := TaskOf(ctx)
	if t == nil {
		return nil
	}
	t.mu.Lock()
	total, unit := t.total, t.unit
	t.mu.Unlock()
	if unit != "bytes" || total < t.a.shownMin() {
		return nil
	}
	if m := t.chunks.Load(); m != nil && !m.segments {
		return nil
	}
	var sum int64
	for i := range n {
		sum += size(i)
	}
	if sum != total {
		return nil
	}
	m := newChunkMap()
	m.segments = true
	for i := range n {
		m.addLocked(size(i))
	}
	t.setChunks(m)
	return m
}

// ShowFiles shows, as the chunks of the analysis ctx carries, where in its object of size bytes the
// files are that an analyzer which reads at offsets is to emit, and what is between them: in order,
// none over another. A file is under way and then done as its child is, if that is read from where it
// lies (Pieces). Call done once what is between them, in [from, to), is dealt with.
func ShowFiles(ctx context.Context, size int64, files []Piece) (done func(from, to int64)) {
	t := TaskOf(ctx)
	if t == nil || t.kind != "analyze" || size < t.a.shownMin() || 2*len(files) >= MaxChunks {
		return func(_, _ int64) {}
	}
	m := newChunkMap()
	m.files = true
	for _, f := range files {
		if f.Off > m.end {
			m.addLocked(f.Off - m.end)
		}
		m.addLocked(f.Len)
	}
	if size > m.end {
		m.addLocked(size - m.end)
	}
	t.setChunks(m)
	return func(from, to int64) { m.setIn(span{from, to}, ChunkDone) }
}

// setIn says the chunks that lie in s are at st. There is one a cell.
func (m *chunkMap) setIn(s span, st ChunkState) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i, _ := slices.BinarySearch(m.ends, s.start+1)
	if i > 0 && m.ends[i-1] < s.start || i == 0 && s.start > 0 {
		i++
	}
	for ; i < len(m.ends) && m.ends[i] <= s.end; i++ {
		if m.states[i] != st {
			m.states[i] = st
			m.version++
		}
	}
}

// showChild says the files of ShowFiles that r reads are at st.
func (t *Task) showChild(r io.Reader, obj Object, st ChunkState) {
	if t == nil {
		return
	}
	m := t.chunks.Load()
	if m == nil || !m.files {
		return
	}
	for _, p := range liesAt(r, obj) {
		if p.Off >= 0 {
			m.setIn(span{p.Off, p.Off + p.Len}, st)
		}
	}
}

// Placed is what a child is read from that says where its bytes lie encoded, in pieces of its object:
// for it to be shown there, and for nothing else.
type Placed interface {
	io.ReaderAt
	Placed() (of io.ReaderAt, at []Piece)
}

// liesAt is where in obj what r reads lies, as it is or encoded; nil if r does not say.
func liesAt(r io.Reader, obj Object) []Piece {
	if s, ok := r.(*io.SectionReader); ok {
		ra, _, _ := s.Outer()
		if p, ok := ra.(Placed); ok {
			if of, at := p.Placed(); same(of, obj) {
				return at
			}
			return nil
		}
	}
	if o, ok := originOf(r); ok && o.params == nil && same(o.from, obj) {
		return o.pieces
	}
	return nil
}

// countSteps shows each of the n things the task ctx carries counts as a chunk. next is the context
// for work on the next of them, what was before it being done: a build it reads is shown there, not
// as the whole of the task. Call it once more when all are done.
func countSteps(ctx context.Context, n int) (next func() context.Context) {
	t, m, i := TaskOf(ctx), newChunkMap(), -1
	for range n {
		m.addLocked(1)
	}
	t.setChunks(m)
	return func() context.Context {
		if i >= 0 {
			m.set(i, ChunkDone)
			t.Add(1)
		}
		if i++; i >= n {
			return ctx
		}
		m.set(i, ChunkActive)
		return placeIn(ctx, int64(i), 1)
	}
}

// maxShownMin is the most a build must be of to be shown by Chunks, however few are reported.
const maxShownMin = 8 << 20

func (a *Archive) shownMin() int64 { return min(a.progressMin, maxShownMin) }

// leastShown is the least part of its row's object a container's member is shown for, if nothing more is
// known of it (tooSmall).
const leastShown = 1. / 4096

// Chunks are the tasks in flight whose chunks are known, or that lie at a known place in
// another's object, or check a recipe, and those they are under, oldest first; and under them those to come and those
// ended (TaskChunks.State). One whose Version is that in have,
// by task, comes with no Ends or States, nor what it says of a delta. Safe to call at any time,
// from any goroutine.
func (a *Archive) Chunks(have map[uint64]uint64) []TaskChunks {
	type shown struct {
		c    TaskChunks
		m    *chunkMap
		work bool    // it has no chunks, and reports work behind its reads (ReportBehind), if done by now
		lost bool    // it, or one it is under, is somewhere unknown in its parent's object
		of   float64 // how much of its row's object it is over
		want bool
	}
	all := map[uint64]*shown{}
	a.tasks.mu.Lock()
	var staged []*Task
	for _, t := range a.tasks.m {
		t.mu.Lock()
		if t.stages {
			staged = append(staged, t)
		}
		t.mu.Unlock()
	}
	a.tasks.mu.Unlock()
	for _, t := range staged { // which takes tasks.mu
		t.bringUpToDate()
	}
	a.tasks.mu.Lock()
	var look func(t *Task) *shown
	look = func(t *Task) *shown {
		if x := all[t.id]; x != nil {
			return x
		}
		x := &shown{c: TaskChunks{ID: t.id, Op: t.id, Kind: t.kind, Name: t.name, State: ChunkActive, Per: 1}, m: t.chunks.Load(), of: 1}
		all[t.id] = x
		t.mu.Lock()
		if t.unit == "bytes" {
			x.c.Total = t.total
			if x.m == nil || t.stages || x.m.segments && !x.m.anyOrder.Load() && (t.kind == "build" || t.kind == "read" || t.kind == "verify" || t.kind == "join" || t.kind == "check") {
				x.c.Front = t.done
			}
		}
		x.c.Unit = t.counts()
		if x.c.Unit != "" && x.m == nil {
			x.c.Front = t.done
		}
		x.work = x.m == nil && t.behind
		t.mu.Unlock()
		if x.m != nil {
			x.m.mu.Lock()
			x.c.Total = max(x.c.Total, x.m.end)
			x.m.mu.Unlock()
		}
		p := a.tasks.m[t.parent]
		if p == nil {
			return x
		}
		up := look(p)
		if a.tasks.passPart(t, p) { // shown however little of the pass it is, and what is in it as of its own
			x.c.Op, x.c.Under, x.c.At, x.c.Len = p.id, p.id, t.at.off, t.at.n
			return x
		}
		x.c.Op, x.c.Under, x.lost, x.of = up.c.Op, p.id, up.lost, up.of
		if t.at.n > 0 {
			x.c.At, x.c.Len = t.at.off, t.at.n
			x.of *= float64(t.at.n) / float64(max(up.c.Total, t.at.n))
		} else if t.kind == "object" {
			x.lost = x.lost || !p.only()
		}
		return x
	}
	var shows []*shown
	stay := map[uint64]bool{} // tasks shown as they were when what they were under ended
	var show func(gs []*ghost, under *shown) bool
	show = func(gs []*ghost, under *shown) (any bool) {
		for _, g := range gs {
			if g.state == ChunkWaiting && g.readBy(under.m, under.c.Front, under.c.Total) {
				g = g.reused()
			}
			x := &shown{c: TaskChunks{ID: g.id, Op: under.c.Op, Kind: g.kind, Name: g.name, Unit: g.unit, Under: under.c.ID, At: g.at.start, Len: g.at.len(), Total: g.total, State: g.state, Below: g.below, Per: 1}, m: g.m, want: true}
			if g.state >= ChunkDone {
				x.c.Front = g.total
			}
			shows = append(shows, x)
			stay[g.id] = true
			show(g.kids, x)
			any = true
		}
		return any
	}
	for _, t := range a.tasks.m {
		x := look(t)
		t.mu.Lock()
		gs := t.ghosts
		t.mu.Unlock()
		check := t.kind == "check" && x.of >= leastShown // over all of its object, and long after the rest of it
		if x.lost || !show(gs, x) && x.m == nil && (x.c.Len == 0 && !x.work && !check || t.tooSmall(x.of)) {
			continue
		}
		for ; x != nil && !x.want; x = all[x.c.Under] {
			x.want = true
		}
	}
	a.tasks.mu.Unlock()
	for _, x := range all {
		if x.want && !stay[x.c.ID] {
			shows = append(shows, x)
		}
	}
	var out []TaskChunks
	for _, x := range shows {
		c := &x.c
		c.Version = uint64(c.Total)<<4 | uint64(c.State)
		if x.work { // its object is read, which says nothing of how far it is
			c.Version |= 1 << 3
			c.Ends, c.States = []int64{c.Total}, []ChunkState{ChunkActive}
		}
		if x.m != nil {
			v, ok := have[c.ID]
			m := x.m
			m.mu.Lock()
			c.Version, c.Per, c.Total = m.version, m.per, max(c.Total, m.end)
			if !ok || v != m.version {
				c.Ends, c.States = slices.Clone(m.ends), slices.Clone(m.states)
				if m.per == 1 {
					c.Ends = append(c.Ends, m.ahead...)
					c.States = append(c.States, make([]ChunkState, len(m.ahead))...)
				}
				c.BaseSize, c.Windows, c.Kept, c.Packed = m.baseSize, m.windows, slices.Clone(m.kept), slices.Clone(m.packed)
			}
			m.mu.Unlock()
		}
		out = append(out, *c)
	}
	slices.SortFunc(out, func(x, y TaskChunks) int { return cmp.Compare(x.ID, y.ID) })
	return out
}
