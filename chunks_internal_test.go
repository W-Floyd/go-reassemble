package reassemble

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"testing"
)

func TestChunkMap(t *testing.T) {
	const w, a, d, r = ChunkWaiting, ChunkActive, ChunkDone, ChunkReused
	type set struct {
		i int
		s ChunkState
	}
	for _, tt := range []struct {
		name   string
		merges int
		sets   []set // of 8 chunks, of 1 to 8 bytes, merged after before of them are set
		before int
		ends   []int64
		states []ChunkState
	}{
		{"as they are", 0, []set{{0, a}, {1, a}, {1, d}, {2, r}}, 0, []int64{1, 3, 6, 10, 15, 21, 28, 36}, []ChunkState{a, d, r, w, w, w, w, w}},
		{"merged, then set", 1, []set{{0, a}, {2, d}, {3, r}, {4, r}, {5, r}, {6, d}}, 0, []int64{3, 10, 21, 36}, []ChunkState{a, d, r, a}},
		{"set, then merged", 1, []set{{0, a}, {2, d}, {3, r}, {4, r}, {5, r}, {6, d}}, 6, []int64{3, 10, 21, 36}, []ChunkState{a, d, r, a}},
		{"merged between", 1, []set{{0, d}, {2, r}, {1, d}, {3, r}, {4, a}}, 2, []int64{3, 10, 21, 36}, []ChunkState{d, r, a, w}},
		{"merged twice", 2, []set{{0, d}, {1, d}, {2, d}, {3, r}, {7, d}}, 3, []int64{10, 36}, []ChunkState{d, a}},
	} {
		m := newChunkMap()
		for i := range 8 {
			m.add(int64(i + 1))
		}
		for _, s := range tt.sets[:tt.before] {
			m.set(s.i, s.s)
		}
		for range tt.merges {
			m.merge()
		}
		for _, s := range tt.sets[tt.before:] {
			m.set(s.i, s.s)
		}
		if !slices.Equal(m.ends, tt.ends) || !slices.Equal(m.states, tt.states) {
			t.Errorf("%s: %v %v, want %v %v", tt.name, m.ends, m.states, tt.ends, tt.states)
		}
	}
}

// TestChunkMapBounded adds more chunks than are kept apart, finishing each before the next as
// a container read as a stream does.
func TestChunkMapBounded(t *testing.T) {
	m := newChunkMap()
	for i := range 3 * MaxChunks {
		if got := m.add(2); got != i {
			t.Fatalf("chunk %d added as %d", i, got)
		}
		if i%2 == 0 {
			m.set(i, ChunkDone)
		} else {
			m.set(i, ChunkReused)
		}
	}
	if len(m.states) != 49152 || m.per != 4 || m.ends[0] != 8 || m.ends[49151] != 393216 {
		t.Errorf("%d cells of %d, the first to %d, the last to %d", len(m.states), m.per, m.ends[0], m.ends[len(m.ends)-1])
	}
	if i := slices.IndexFunc(m.states, func(s ChunkState) bool { return s != ChunkDone }); i >= 0 {
		t.Errorf("cell %d is %d, want done", i, m.states[i])
	}
}

func TestChunks(t *testing.T) {
	a := &Archive{archive: &archive{progressMin: 10}}
	pass, pt := a.withTask(context.Background(), "packing", "", 100)
	blob, bt := a.withTask(pass, "pack", "blob", 10)
	build, ct := a.withTask(blob, "build", "splice@1", 10)
	defer pt.End()
	defer bt.End()
	segs := []Segment{{Input: -1, Len: 4}, {Input: -1, Len: 6}}
	// A nested build of too few bytes for a task of its own is not the task's.
	if err := CopySegments(build, a, nil, segs[:1], io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := a.Chunks(nil); len(got) != 0 {
		t.Errorf("part of a build: %+v", got)
	}
	if err := CopySegments(build, a, nil, segs, io.Discard); err != nil {
		t.Fatal(err)
	}
	got := a.Chunks(nil)
	if len(got) != 1 || got[0].ID != ct.id || got[0].Op != bt.id || got[0].Total != 10 || got[0].Per != 1 ||
		!slices.Equal(got[0].Ends, []int64{4, 10}) || !slices.Equal(got[0].States, []ChunkState{ChunkDone, ChunkDone}) {
		t.Fatalf("build: %+v", got)
	}
	if got[0].Front != 0 {
		t.Errorf("written to %d before anything was", got[0].Front)
	}
	ct.Set(7, 0)
	if got = a.Chunks(nil); got[0].Front != 7 {
		t.Errorf("written to %d, want 7", got[0].Front)
	}
	if again := a.Chunks(map[uint64]uint64{ct.id: got[0].Version}); len(again) != 1 || again[0].Ends != nil {
		t.Errorf("unchanged: %+v", again)
	}
	if ct.End(); len(a.Chunks(nil)) != 0 {
		t.Error("an ended task's chunks are shown")
	}
}

func TestPassChunks(t *testing.T) {
	a := &Archive{archive: &archive{logf: func(string, ...any) {}, log: slog.New(slog.DiscardHandler)}}
	a.SetProgressEvery(DefaultProgressEvery)
	x, y, z := Hash{1}, Hash{2}, Hash{3}
	p := newProgress(a, "packing", []Hash{x, y, z, x}, map[Hash]int64{x: 5, y: 1, z: 2})
	p.begin(y)
	p.end(y)
	p.end(y) // counted once
	p.begin(z)
	c := a.Chunks(nil)
	if len(c) != 1 || c[0].Op != p.task.id || !slices.Equal(c[0].Ends, []int64{5, 6, 8}) || !slices.Equal(c[0].States, []ChunkState{ChunkWaiting, ChunkDone, ChunkActive}) {
		t.Errorf("%+v", c)
	}
	p.stop()
	if p = newProgress(a, "joining", []Hash{x}, map[Hash]int64{x: 5}); len(a.Chunks(nil)) != 0 {
		t.Error("a pass over one object hides that object's chunks")
	}
	p.stop()
}

func TestChunkWindows(t *testing.T) {
	a := &Archive{archive: &archive{}}
	_, ct := a.withTask(context.Background(), "chunks", "base", 0)
	defer ct.End()
	m := newChunkMap()
	m.add(4)
	m.add(3)
	m.against(20, [][][2]int{{{5, 9}}, {{0, 2}, {4, 12}}}, []int{7, 0})
	ct.setChunks(m)
	v := a.Chunks(nil)[0].Version
	m.keep(1, 2)
	c := a.Chunks(map[uint64]uint64{ct.id: v})[0]
	if c.BaseSize != 20 || !slices.Equal(c.Windows, []ChunkWindow{{5, 4, 7}, {0, 12, 0}}) || !slices.Equal(c.Kept, []int64{-1, 2}) ||
		!slices.Equal(c.States, []ChunkState{ChunkWaiting, ChunkDone}) {
		t.Errorf("%+v", c)
	}
}

func BenchmarkChunkMap(b *testing.B) {
	m := newChunkMap()
	for b.Loop() {
		i := m.add(512)
		m.set(i, ChunkActive)
		m.set(i, ChunkDone)
	}
}
