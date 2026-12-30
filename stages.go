package reassemble

import (
	"context"
	"sync/atomic"
)

// Stages is a task that takes one object through several passes, one after another: stored, then
// verified. What each does is shown at its place in the whole.
type Stages struct {
	t      *Task
	ctx    context.Context
	starts []int64 // of each stage, and the end of the last
	at     atomic.Int32
	m      *chunkMap
}

// StartStages starts a task of kind over name whose stages are of so many bytes each. End it when done.
func (a *Archive) StartStages(ctx context.Context, kind, name string, sizes ...int64) *Stages {
	s := &Stages{starts: []int64{0}, m: newChunkMap()}
	for _, n := range sizes {
		s.starts = append(s.starts, s.starts[len(s.starts)-1]+n)
		s.m.add(n)
	}
	s.at.Store(-1)
	s.ctx, s.t = a.withTask(ctx, kind, name, s.starts[len(sizes)])
	s.t.mu.Lock()
	s.t.stages = true
	s.t.mu.Unlock()
	s.t.setChunks(s.m)
	s.t.setRefresh(s.refresh)
	return s
}

// In is a context for stage i, those before it being done.
func (s *Stages) In(i int) context.Context {
	s.upTo(i)
	s.at.Store(int32(i))
	s.m.set(i, ChunkActive)
	return placeIn(s.ctx, s.starts[i], s.starts[i+1]-s.starts[i])
}

func (s *Stages) upTo(i int) {
	for j := max(int(s.at.Load()), 0); j < i; j++ {
		s.m.set(j, ChunkDone)
	}
	s.t.Set(s.starts[i], 0)
}

// End ends it: all of it is done, unless err.
func (s *Stages) End(err error) {
	s.t.setRefresh(nil)
	if err == nil {
		s.upTo(len(s.starts) - 1)
	}
	s.t.End()
}

// refresh counts what the stage under way has done of its bytes.
func (s *Stages) refresh() {
	i := s.at.Load()
	if i < 0 {
		return
	}
	n := s.starts[i+1] - s.starts[i]
	a, share := s.t.a, 0.
	a.tasks.mu.Lock()
	for _, k := range a.tasks.m {
		if k.parent != s.t.id || k.at.off != s.starts[i] {
			continue
		}
		k.mu.Lock()
		if k.total > 0 {
			share = max(share, min(float64(k.done)/float64(k.total), 1))
		}
		k.mu.Unlock()
	}
	a.tasks.mu.Unlock()
	if s.at.Load() == i { // else that stage is over
		s.t.raise(s.starts[i] + int64(share*float64(n)))
	}
}
