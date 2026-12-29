package reassemble

import (
	"context"
	"slices"
	"sync"
)

// ChunkState is how far a chunk of a task's object has got.
type ChunkState uint8

const (
	ChunkWaiting ChunkState = iota
	ChunkActive             // or, of several shown as one, some are done
	ChunkDone
	ChunkReused // stored already
)

// TaskChunks is how far each chunk of a task's object has got: a delta's windows, a
// container's files and what is between them, a joined file's parts, a build's segments.
type TaskChunks struct {
	ID         uint64 // the task's
	Op         uint64 // the OpStatus it is under: one of Status's Ops, or of their Parts
	Kind, Name string
	// Total is the object's bytes, if known: more than the last of Ends while its chunks
	// are still being found.
	Total int64
	// Version changes whenever Ends or States do.
	Version uint64
	// Per is how many chunks each of States is: 1, unless there are more than MaxChunks.
	Per    int
	Ends   []int64 // the offset each ends at
	States []ChunkState
	// Front is how far a build has written, in order: what is before it of a chunk under way
	// is done. It changes without Version.
	Front int64
	// Of a delta's windows alone: the size of its base, Name; where in it each chunk's window
	// is; and how many bytes each chunk's delta took, -1 until it is done.
	BaseSize int64
	Windows  []ChunkWindow
	Kept     []int64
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
	segments bool // of layChunks

	mu      sync.Mutex
	version uint64
	n, per  int // chunks added, and how many a cell is
	end     int64
	ends    []int64
	states  []ChunkState
	// left is how many of each cell's chunks are not finished, with chunkMade set if one was
	// done, not reused. nil while per is 1.
	left []uint32

	baseSize int64
	windows  []ChunkWindow // not changed once set
	kept     []int64
}

const chunkMade = 1 << 31

func newChunkMap() *chunkMap { return &chunkMap{per: 1} }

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

// merge makes each two cells one. There is an even number, each full.
func (m *chunkMap) merge() {
	if m.left == nil {
		m.left = make([]uint32, len(m.states))
		for i, s := range m.states {
			switch s {
			case ChunkDone:
				m.left[i] = chunkMade
			case ChunkWaiting, ChunkActive:
				m.left[i] = 1
			}
		}
	}
	k := len(m.ends) / 2
	for i := range k {
		x, y := 2*i, 2*i+1
		m.ends[i] = m.ends[y]
		m.left[i] = m.left[x]&^chunkMade + m.left[y]&^chunkMade | (m.left[x]|m.left[y])&chunkMade
		switch {
		case m.left[i]&^chunkMade == 0:
			m.states[i] = m.finished(i)
		case m.states[x] == ChunkWaiting && m.states[y] == ChunkWaiting:
			m.states[i] = ChunkWaiting
		default:
			m.states[i] = ChunkActive
		}
	}
	m.ends, m.states, m.left = m.ends[:k], m.states[:k], m.left[:k]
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
	if unit != "bytes" || total < t.a.progressMin {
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

// Chunks are the chunks of the tasks in flight whose chunks are known, oldest first. One whose
// Version is that in have, by task, comes with no Ends or States, nor what it says of a delta. Safe to call at any
// time, from any goroutine.
func (a *Archive) Chunks(have map[uint64]uint64) []TaskChunks {
	var out []TaskChunks
	var maps []*chunkMap
	a.tasks.mu.Lock()
	for _, t := range a.tasks.m {
		m := t.chunks.Load()
		if m == nil {
			continue
		}
		op := t
		for under := (*Task)(nil); ; {
			p := a.tasks.m[op.parent]
			if p == nil {
				if op.name == "" && under != nil { // a pass: its parts are listed
					op = under
				}
				break
			}
			under, op = op, p
		}
		c := TaskChunks{ID: t.id, Op: op.id, Kind: t.kind, Name: t.name}
		t.mu.Lock()
		if t.unit == "bytes" {
			c.Total = t.total
		}
		if m.segments && t.kind == "build" {
			c.Front = t.done
		}
		t.mu.Unlock()
		out, maps = append(out, c), append(maps, m)
	}
	a.tasks.mu.Unlock()
	for i, m := range maps {
		c := &out[i]
		v, ok := have[c.ID]
		m.mu.Lock()
		c.Version, c.Per, c.Total = m.version, m.per, max(c.Total, m.end)
		if !ok || v != m.version {
			c.Ends, c.States = slices.Clone(m.ends), slices.Clone(m.states)
			c.BaseSize, c.Windows, c.Kept = m.baseSize, m.windows, slices.Clone(m.kept)
		}
		m.mu.Unlock()
	}
	slices.SortFunc(out, func(x, y TaskChunks) int { return int(x.ID) - int(y.ID) })
	return out
}
