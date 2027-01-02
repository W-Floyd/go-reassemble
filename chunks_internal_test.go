package reassemble

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"testing"
)

func TestChunkMap(t *testing.T) {
	const w, q, a, d, r = ChunkWaiting, ChunkQueued, ChunkActive, ChunkDone, ChunkReused
	type set struct {
		i int
		s ChunkState
	}
	for _, tt := range []struct {
		name   string
		merges int
		sets   []set // queued is queue's; of 8 chunks, of 1 to 8 bytes, merged after before of them are set
		before int
		ends   []int64
		states []ChunkState
	}{
		{"as they are", 0, []set{{0, a}, {1, a}, {1, d}, {2, r}}, 0, []int64{1, 3, 6, 10, 15, 21, 28, 36}, []ChunkState{a, d, r, w, w, w, w, w}},
		{"merged, then set", 1, []set{{0, a}, {2, d}, {3, r}, {4, r}, {5, r}, {6, d}}, 0, []int64{3, 10, 21, 36}, []ChunkState{a, d, r, a}},
		{"set, then merged", 1, []set{{0, a}, {2, d}, {3, r}, {4, r}, {5, r}, {6, d}}, 6, []int64{3, 10, 21, 36}, []ChunkState{a, d, r, a}},
		{"merged between", 1, []set{{0, d}, {2, r}, {1, d}, {3, r}, {4, a}}, 2, []int64{3, 10, 21, 36}, []ChunkState{d, r, a, w}},
		{"queued", 0, []set{{0, a}, {1, a}, {0, q}, {2, d}, {2, q}, {3, r}, {3, q}, {4, q}}, 0, []int64{1, 3, 6, 10, 15, 21, 28, 36}, []ChunkState{q, a, d, r, w, w, w, w}},
		{"one of two queued", 1, []set{{0, a}, {1, a}, {0, q}, {2, d}, {2, q}}, 0, []int64{3, 10, 21, 36}, []ChunkState{a, a, w, w}},
		{"queued, then merged", 1, []set{{0, a}, {0, q}, {1, a}, {1, q}, {2, a}, {2, q}, {4, d}, {5, a}, {5, q}}, 9, []int64{3, 10, 21, 36}, []ChunkState{q, a, a, w}},
		{"queued, merged, then done", 1, []set{{0, a}, {0, q}, {1, a}, {1, q}, {0, d}, {1, d}}, 4, []int64{3, 10, 21, 36}, []ChunkState{d, w, w, w}},
		{"merged twice", 2, []set{{0, d}, {1, d}, {2, d}, {3, r}, {7, d}}, 3, []int64{10, 36}, []ChunkState{d, a}},
	} {
		m := newChunkMap()
		for i := range 8 {
			m.add(int64(i + 1))
		}
		set := func(s set) {
			if s.s == q {
				m.queue(s.i)
			} else {
				m.set(s.i, s.s)
			}
		}
		for _, s := range tt.sets[:tt.before] {
			set(s)
		}
		for range tt.merges {
			m.merge()
		}
		for _, s := range tt.sets[tt.before:] {
			set(s)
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
	if len(got) != 3 || got[0].ID != pt.id || got[1].ID != bt.id || got[1].Op != pt.id || got[1].Under != pt.id || got[1].Ends != nil {
		t.Fatalf("what the build is under: %+v", got)
	}
	got = got[2:]
	if got[0].ID != ct.id || got[0].Op != pt.id || got[0].Under != bt.id || got[0].Total != 10 || got[0].Per != 1 ||
		!slices.Equal(got[0].Ends, []int64{4, 10}) || !slices.Equal(got[0].States, []ChunkState{ChunkDone, ChunkDone}) {
		t.Fatalf("build: %+v", got)
	}
	if got[0].Front != 0 {
		t.Errorf("written to %d before anything was", got[0].Front)
	}
	ct.Set(7, 0)
	if got = a.Chunks(nil)[2:]; got[0].Front != 7 {
		t.Errorf("written to %d, want 7", got[0].Front)
	}
	if again := a.Chunks(map[uint64]uint64{ct.id: got[0].Version}); len(again) != 3 || again[2].Ends != nil {
		t.Errorf("unchanged: %+v", again)
	}
	if ct.End(); len(a.Chunks(nil)) != 3 || a.Chunks(nil)[2].State != ChunkDone {
		t.Errorf("once ended: %+v", a.Chunks(nil))
	}
	bt.End()
	pt.End()
	for _, tt := range []struct {
		kind     string
		anyOrder bool
		front    int64
	}{{"build", false, 7}, {"read", false, 7}, {"verify", false, 7}, {"verify", true, 0}, {"join", false, 7}, {"check", false, 7}, {"check", true, 0}, {"object", false, 0}} {
		ctx, k := a.withTask(context.Background(), tt.kind, "x", 10)
		m := layChunks(ctx, len(segs), func(i int) int64 { return segs[i].Len })
		m.anyOrder.Store(tt.anyOrder)
		m.set(1, ChunkActive)
		k.Set(7, 0)
		if got := a.Chunks(nil); len(got) != 1 || got[0].Front != tt.front {
			t.Errorf("%s, in any order %v: %+v, want written to %d", tt.kind, tt.anyOrder, got, tt.front)
		}
		k.End()
	}
}

// TestChunksPlaced: a task with no chunks is there if it lies at a known place in its parent's
// object, and is not too little of its row's to show; none is whose place is not known.
func TestChunksPlaced(t *testing.T) {
	type task struct {
		under  string // "": ctx's
		kind   string // "end": name's ends
		name   string
		total  int64
		at, n  int64 // in under's
		chunks bool
	}
	for _, tt := range []struct {
		name  string
		tasks []task
		want  []string // each "name under at+len", of row "row", and whether it is done
	}{
		{"nothing placed", []task{{"", "object", "row", 100, 0, 0, false}, {"row", "build", "b", 100, 0, 0, false}}, nil},
		{"placed", []task{{"", "object", "row", 100, 0, 0, false}, {"row", "analyze", "an", 100, 0, 0, false}, {"an", "object", "m", 50, 20, 50, false}},
			[]string{"row  0+0", "an row 0+0", "m an 20+50"}},
		{"under one placed", []task{{"", "verify", "row", 100, 0, 0, true}, {"row", "build", "b", 50, 20, 50, false}, {"b", "build", "c", 10, 0, 0, false}, {"c", "build", "d", 5, 3, 5, false}},
			[]string{"row  0+0", "b row 20+50", "c b 0+0", "d c 3+5"}},
		{"too little to show, but for its chunks", []task{{"", "object", "row", 1 << 20, 0, 0, true}, {"row", "object", "a", 255, 0, 255, false}, {"row", "object", "b", 255, 300, 255, true}, {"row", "object", "c", 256, 600, 256, false}},
			[]string{"row  0+0", "b row 300+255", "c row 600+256"}},
		{"decoded, all there is", []task{{"", "object", "row", 100, 0, 0, false}, {"row", "object", "plain", 900, 0, 0, true}},
			[]string{"row  0+0", "plain row 0+0"}},
		{"checked", []task{{"", "object", "row", 1 << 20, 0, 0, true}, {"row", "object", "m", 256, 0, 256, false}, {"m", "analyze", "an", 256, 0, 0, false}, {"an", "check", "c", 256, 0, 0, false},
			{"row", "object", "little", 255, 300, 255, false}, {"little", "check", "d", 255, 0, 0, false}},
			[]string{"row  0+0", "m row 0+256", "an m 0+0", "c an 0+0"}},
		{"checked, and ended", []task{{"", "object", "row", 100, 0, 0, true}, {"row", "check", "c", 100, 0, 0, false}, {kind: "end", name: "c"}},
			[]string{"row  0+0"}},
		{"behind its reads", []task{{"", "object", "row", 100, 0, 0, false}, {"row", "behind", "an", 100, 0, 0, false}},
			[]string{"row  0+0", "an row 0+0 [100] 2 to 50"}},
		{"behind its reads, however little", []task{{"", "object", "row", 1 << 20, 0, 0, true}, {"row", "object", "m", 255, 0, 255, false}, {"m", "behind", "an", 255, 0, 0, false}},
			[]string{"row  0+0", "m row 0+255", "an m 0+0 [255] 2 to 127"}},
		{"behind its reads no more", []task{{"", "object", "row", 100, 0, 0, false}, {"row", "caught up", "an", 100, 0, 0, false}},
			[]string{"row  0+0", "an row 0+0"}},
		{"behind its reads no more, and ended", []task{{"", "object", "row", 100, 0, 0, false}, {"row", "object", "m", 50, 20, 50, false}, {"m", "caught up", "an", 50, 0, 0, false}, {kind: "end", name: "an"}},
			[]string{"row  0+0", "m row 20+50", "an m 0+0 done"}},
		{"ended, joined and unpacked, with many checks", []task{{"", "storing", "row", 100, 0, 0, false}, {"row", "ingest", "in", 100, 0, 100, false}, {"in", "join", "img", 90, 0, 0, true}, {kind: "end", name: "img"}, {"in", "object", "img2", 90, 0, 0, true}, {kind: "end", name: "img2"},
			{"in", "build", "1", 9, 0, 0, true}, {kind: "end", name: "1"}, {"in", "build", "2", 9, 0, 0, true}, {kind: "end", name: "2"}, {"in", "build", "3", 9, 0, 0, true}, {kind: "end", name: "3"}, {"in", "build", "4", 9, 0, 0, true}, {kind: "end", name: "4"}, {"in", "build", "5", 9, 0, 0, true}, {kind: "end", name: "5"}},
			[]string{"row  0+0", "in row 0+100", "img in 0+0 done", "img2 in 0+0 done", "2 in 0+0 done", "3 in 0+0 done", "4 in 0+0 done", "5 in 0+0 done"}},
		{"somewhere in it", []task{{"", "object", "row", 100, 0, 0, true}, {"row", "object", "x", 9, 0, 0, true}, {"x", "build", "y", 9, 1, 8, true}, {"row", "object", "z", 9, 4, 9, false}},
			[]string{"row  0+0", "z row 4+9"}},
		{"ended", []task{{"", "verify", "row", 100, 0, 0, true}, {"row", "build", "b", 50, 20, 50, false}, {"b", "build", "c", 10, 0, 0, true}, {"c", "build", "d", 5, 3, 5, false}, {kind: "end", name: "d"}, {kind: "end", name: "c"}, {kind: "end", name: "b"}},
			[]string{"row  0+0", "b row 20+50 done", "c b 0+0 done", "d c 3+5 done"}},
		{"ended, then done over", []task{{"", "verify", "row", 100, 0, 0, true}, {"row", "build", "b", 50, 20, 50, true}, {kind: "end", name: "b"}, {"row", "build", "e", 50, 20, 50, false}},
			[]string{"row  0+0", "b row 20+50 done", "e row 20+50"}},
		{"ended, then other things done at its place, some often", []task{{"", "verify", "row", 100, 0, 0, true}, {"row", "plan", "p", 50, 20, 50, false}, {kind: "end", name: "p"}, {"row", "read", "r1", 50, 20, 50, false}, {kind: "end", name: "r1"}, {"row", "read", "r2", 50, 20, 50, false}, {kind: "end", name: "r2"},
			{"row", "build", "1", 50, 20, 50, false}, {kind: "end", name: "1"}, {"row", "build", "2", 50, 20, 50, false}, {kind: "end", name: "2"}, {"row", "build", "3", 50, 20, 50, false}, {kind: "end", name: "3"}, {"row", "build", "4", 50, 20, 50, false}, {kind: "end", name: "4"}, {"row", "build", "5", 50, 20, 50, false}, {kind: "end", name: "5"}},
			[]string{"row  0+0", "p row 20+50 done", "r2 row 20+50 done", "2 row 20+50 done", "3 row 20+50 done", "4 row 20+50 done", "5 row 20+50 done"}},
		{"to come, and first read at its place", []task{{"", "verify", "row", 100, 0, 0, true}, {"row", "to come", "x", 50, 20, 50, false}, {"row", "read", "r", 50, 20, 50, false}, {kind: "end", name: "r"}},
			[]string{"row  0+0", "x row 20+50 waiting", "r row 20+50 done"}},
		{"ended, nothing known of it", []task{{"", "verify", "row", 100, 0, 0, true}, {"row", "build", "b", 50, 20, 50, false}, {"b", "build", "c", 10, 0, 0, false}, {kind: "end", name: "c"}},
			[]string{"row  0+0", "b row 20+50"}},
		{"ended, little", []task{{"", "verify", "row", 1 << 20, 0, 0, true}, {"row", "build", "a", 255, 0, 255, true}, {kind: "end", name: "a"},
			{"row", "build", "b", 1 << 20, 0, 1 << 20, false}, {"b", "build", "c", 1 << 20, 0, 1 << 20, false}, {"c", "build", "d", 1 << 20, 0, 1 << 20, true}, {kind: "end", name: "d"}},
			[]string{"row  0+0", "a row 0+255 done", "b row 0+1048576", "c b 0+1048576", "d c 0+1048576 done"}},
		{"ended, little, with no chunks", []task{{"", "verify", "row", 1 << 20, 0, 0, true}, {"row", "build", "a", 255, 0, 255, false}, {kind: "end", name: "a"}},
			[]string{"row  0+0", "a row 0+255 done"}},
		{"ended, too little, of a container", []task{{"", "object", "row", 1 << 20, 0, 0, true}, {"row", "object", "a", 255, 0, 255, false}, {kind: "end", name: "a"}},
			[]string{"row  0+0"}},
		{"ended, little, and what was under it", []task{{"", "verify", "row", 1 << 20, 0, 0, true}, {"row", "build", "a", 255, 0, 255, false}, {"a", "build", "b", 99, 0, 99, true}, {kind: "end", name: "b"}, {kind: "end", name: "a"}},
			[]string{"row  0+0", "a row 0+255 done", "b a 0+99 done"}},
		{"of a pass, however little", []task{{"", "packing", "", 1 << 20, 0, 0, true}, {"", "pack", "x", 2, 10, 2, false}, {"x", "build", "b", 2, 0, 1, false}, {"", "pack", "y", 2, 12, 2, false}},
			[]string{"  0+0", "x pass 10+2", "b x 0+1", "y pass 12+2"}},
		{"of a pass, ended", []task{{"", "packing", "", 100, 0, 0, true}, {"", "pack", "x", 50, 10, 50, false}, {"x", "build", "b", 50, 0, 25, true}, {kind: "end", name: "b"}, {kind: "end", name: "x"}},
			[]string{"  0+0", "x pass 10+50 done", "b x 0+25 done"}},
		{"of a pass, unpacked, then ended", []task{{"", "revising", "", 1 << 20, 0, 0, true}, {"", "object", "x", 2000, 10, 2000, false}, {"x", "analyze", "an", 2000, 0, 0, true}, {"an", "object", "m", 9, 20, 9, true}, {"m", "build", "b", 9, 0, 0, true}, {kind: "end", name: "b"}, {kind: "end", name: "m"}, {kind: "end", name: "an"}, {kind: "end", name: "x"}},
			[]string{"  0+0", "x pass 10+2000 done", "an x 0+0 done", "m an 20+9 done", "b m 0+0 done"}},
		{"all of a row, ended", []task{{"", "object", "row", 100, 0, 0, false}, {"row", "analyze", "an", 100, 0, 0, true}, {"an", "object", "m", 50, 20, 50, false}, {kind: "end", name: "m"}, {kind: "end", name: "an"}},
			[]string{"row  0+0", "an row 0+0 done", "m an 20+50 done"}},
		{"ended, its place unknown", []task{{"", "object", "row", 100, 0, 0, true}, {"row", "object", "x", 9, 0, 0, true}, {"row", "object", "y", 9, 0, 0, true}, {kind: "end", name: "x"}, {kind: "end", name: "y"}},
			[]string{"row  0+0"}},
		{"ended, decoded, all there is", []task{{"", "object", "row", 100, 0, 0, true}, {"row", "object", "m", 50, 20, 50, false}, {"m", "analyze", "an", 50, 0, 0, false}, {"an", "object", "plain", 90, 0, 0, false},
			{"plain", "analyze", "in", 90, 0, 0, false}, {"in", "object", "p", 30, 10, 30, false}, {kind: "end", name: "p"}, {kind: "end", name: "in"}, {kind: "end", name: "plain"}, {"an", "build", "check", 50, 0, 0, true}, {kind: "end", name: "check"}, {kind: "end", name: "an"}, {kind: "end", name: "m"}},
			[]string{"row  0+0", "m row 20+50 done", "an m 0+0 done", "plain an 0+0 done", "in plain 0+0 done", "p in 10+30 done", "check an 0+0 done"}},
		{"ended, decoded, then not all there is", []task{{"", "object", "row", 100, 0, 0, true}, {"row", "analyze", "an", 100, 0, 0, true}, {"an", "object", "x", 90, 0, 0, true}, {kind: "end", name: "x"}, {"an", "object", "y", 9, 0, 0, true}, {kind: "end", name: "y"}},
			[]string{"row  0+0", "an row 0+0"}},
		{"to come, and read without being built", []task{{"", "build", "row", 100, 0, 0, false}, {"row", "to come", "x", 40, 0, 40, false}, {"row", "to come", "y", 40, 40, 40, false}, {"row", "to come", "z", 100, 0, 0, false}, {kind: "written", name: "row", total: 40}},
			[]string{"row  0+0", "x row 0+40 reused", "y row 40+40 waiting", "z row 0+0 waiting"}},
		{"ended, some of it not built", []task{{"", "object", "row", 100, 0, 0, true}, {"row", "build", "b", 50, 10, 50, false}, {"b", "to come", "x", 20, 0, 20, false}, {"b", "to come", "y", 50, 0, 0, false}, {kind: "written", name: "b", total: 50}, {kind: "end", name: "b"}},
			[]string{"row  0+0", "b row 10+50 done", "x b 0+20 reused", "y b 0+0 reused"}},
		{"given up, some of it not reached", []task{{"", "object", "row", 100, 0, 0, true}, {"row", "build", "b", 50, 10, 50, false}, {"b", "to come", "x", 20, 30, 20, false}, {kind: "written", name: "b", total: 25}, {kind: "end", name: "b"}},
			[]string{"row  0+0", "b row 10+50 done", "x b 30+20 reused"}},
		{"ended before what is under it", []task{{"", "verify", "row", 100, 0, 0, true}, {"row", "build", "b", 50, 10, 50, true}, {"b", "build", "x", 20, 30, 20, true}, {"x", "build", "y", 20, 0, 0, true}, {kind: "end", name: "b"}},
			[]string{"row  0+0", "b row 10+50 done", "x b 30+20 done", "y x 0+0 done"}},
		{"ended before what is under it, that then ended", []task{{"", "verify", "row", 100, 0, 0, true}, {"row", "build", "b", 50, 10, 50, true}, {"b", "build", "x", 20, 30, 20, true}, {kind: "end", name: "b"}, {kind: "end", name: "x"}},
			[]string{"row  0+0", "b row 10+50 done", "x b 30+20 done"}},
	} {
		a := &Archive{archive: &archive{progressMin: 1 << 40}}
		ctxs, ids := map[string]context.Context{"": context.Background()}, map[uint64]string{}
		var top uint64
		for _, x := range tt.tasks {
			if x.kind == "end" {
				TaskOf(ctxs[x.name]).End()
				continue
			}
			if x.kind == "written" {
				TaskOf(ctxs[x.name]).Set(x.total, 0)
				continue
			}
			ctx := ctxs[x.under]
			if x.kind == "to come" {
				a.tasks.next++
				p := TaskOf(ctx)
				p.ghosts = append(p.ghosts, &ghost{id: a.tasks.next, kind: "build", name: x.name, at: span{x.at, x.at + x.n}, total: x.total})
				continue
			}
			if x.n > 0 {
				ctx = placeIn(ctx, x.at, x.n)
			}
			ctx, k := a.withTask(ctx, x.kind, x.name, x.total)
			if x.chunks {
				m := newChunkMap()
				m.add(x.total)
				k.setChunks(m)
			}
			switch x.kind {
			case "behind":
				ReportBehind(ctx, x.total/2, 0)
			case "caught up":
				ReportBehind(ctx, x.total, 0)
			}
			ctxs[x.name], ids[k.id] = ctx, cmp.Or(x.name, "pass")
			top = cmp.Or(top, k.id)
		}
		var got []string
		for _, c := range a.Chunks(nil) {
			s := fmt.Sprintf("%s %s %d+%d", c.Name, ids[c.Under], c.At, c.Len)
			if c.State != ChunkActive {
				s += map[ChunkState]string{ChunkWaiting: " waiting", ChunkDone: " done", ChunkReused: " reused"}[c.State]
			}
			if c.Kind == "behind" {
				s += fmt.Sprintf(" %d %d to %d", c.Ends, c.States[0], c.Front)
			}
			got = append(got, s)
			if c.Op != top {
				t.Errorf("%s: %s is of row %s", tt.name, c.Name, ids[c.Op])
			}
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

// TestPassKeepsLayers: what was under a pass's ended objects stays, but for what does not show in
// the pass, of those longest ended, once there is too much.
func TestPassKeepsLayers(t *testing.T) {
	a := &Archive{archive: &archive{progressMin: 1 << 40}}
	const parts, members, size = 40, 400, 1000
	pass, pt := a.withTask(context.Background(), "revising", "", parts*size)
	defer pt.End()
	for i := range int64(parts) {
		ctx, o := a.withTask(placeIn(pass, i*size, size), "object", fmt.Sprint(i), size)
		actx, an := a.withTask(ctx, "analyze", "an", size)
		for m := range int64(members) {
			_, k := a.withTask(placeIn(actx, 2*m, 2), "build", "b", 2)
			k.End()
		}
		_, k := a.withTask(placeIn(actx, 900, 100), "build", "big", 100)
		k.End()
		an.End()
		o.End()
	}
	parent, name := map[uint64]uint64{}, map[uint64]string{}
	under := map[string]int{}
	for _, c := range a.Chunks(nil) {
		parent[c.ID], name[c.ID] = c.Under, c.Name
	}
	for id := range parent {
		for up := parent[id]; up != 0; up = parent[up] {
			if parent[up] == pt.id {
				under[name[up]]++
			}
		}
	}
	// 403 each with itself: 20 whole are 8060, and 20 of 3 are 60 more.
	for i := range parts {
		want := 402
		if i < 20 {
			want = 2 // the analysis, and the one large enough
		}
		if got := under[fmt.Sprint(i)]; got != want {
			t.Errorf("under object %d: %d, want %d", i, got, want)
		}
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

// TestCountSteps: what a task that counts reads is shown at the one it is at, and once ended stays
// there, and never stands for the whole of the task.
func TestCountSteps(t *testing.T) {
	a := &Archive{archive: &archive{progressMin: 1 << 40}}
	ctx, top := a.countTask(context.Background(), "finding", "split files", "names", 3)
	next := countSteps(ctx, 3)
	read := func(ctx context.Context) *Task {
		_, b := a.withTask(ctx, "build", "splice@1", 50)
		b.setChunks(newChunkMap())
		return b
	}
	const w, x, d = ChunkWaiting, ChunkActive, ChunkDone
	var b *Task
	for _, tt := range []struct {
		name   string
		do     func()
		states []ChunkState
		builds []string // each at+len, and state
	}{
		{"not begun", func() {}, []ChunkState{w, w, w}, nil},
		{"the first, its build under way", func() { b = read(next()) }, []ChunkState{x, w, w}, []string{"0+1 2"}},
		{"its build ended", func() { b.End() }, []ChunkState{x, w, w}, []string{"0+1 3"}},
		{"the second, reading nothing", func() { next() }, []ChunkState{d, x, w}, []string{"0+1 3"}},
		{"the last", func() { b = read(next()) }, []ChunkState{d, d, x}, []string{"0+1 3", "2+1 2"}},
		{"all done", func() { b.End(); next() }, []ChunkState{d, d, d}, []string{"0+1 3", "2+1 3"}},
	} {
		tt.do()
		var builds []string
		for _, c := range a.Chunks(nil) {
			if c.ID != top.id {
				builds = append(builds, fmt.Sprintf("%d+%d %d", c.At, c.Len, c.State))
			} else if c.Total != 3 || !slices.Equal(c.States, tt.states) {
				t.Errorf("%s: %v of %d, want %v", tt.name, c.States, c.Total, tt.states)
			}
		}
		if !slices.Equal(builds, tt.builds) {
			t.Errorf("%s: builds %q, want %q", tt.name, builds, tt.builds)
		}
	}
	if top.End(); top.doneNow() != 3 {
		t.Errorf("%d done, want 3", top.doneNow())
	}
}

// TestPartsRead: what is built to read a part is under the read, not beside it in the name's place.
func TestPartsRead(t *testing.T) {
	a := &Archive{archive: &archive{progressMin: 1 << 40}}
	ctx, top := a.countTask(context.Background(), "finding", "split files", "names", 2)
	defer top.End()
	ctx = countSteps(ctx, 2)()
	for _, part := range []string{"x", "y"} {
		rctx, r := StartTask(ctx, "read", part, 64)
		for range 2 {
			_, b := a.withTask(rctx, "build", "splice@1", 50<<20)
			defer b.End()
			b.setChunks(newChunkMap())
		}
		var got []string
		for _, c := range a.Chunks(nil)[1:] {
			got = append(got, fmt.Sprintf("%s %v %d+%d", c.Name, c.Under == top.id, c.At, c.Len))
		}
		if want := []string{part + " true 0+1", "splice@1 false 0+0", "splice@1 false 0+0"}; !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", part, got, want)
		}
		for _, c := range a.Chunks(nil) {
			if c.Kind == "build" {
				a.tasks.mu.Lock()
				b := a.tasks.m[c.ID]
				a.tasks.mu.Unlock()
				b.End()
			}
		}
		r.End()
	}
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

// halves is an op of one input, twice over.
type halves struct{ Op }

func (halves) Layout(_ json.RawMessage, in []Input, _ int64) ([]Segment, error) {
	n := in[0].Size()
	return []Segment{{Input: 0, Len: n}, {Input: 1, Len: n}}, nil
}

// TestToCome: what is to come is told however little and deep it is, and laid out once, though it is
// needed in more places than could be listed.
func TestToCome(t *testing.T) {
	a := &Archive{archive: &archive{progressMin: 1}}
	n := &node{size: 1}
	for i := range 41 {
		ref := InputSpec{Ref: &Ref{Size: n.size}}
		n = &node{size: 2 * n.size, op: halves{}, inputs: []*node{n, n}, recipe: &Recipe{Op: fmt.Sprint("halves@", i), Inputs: []InputSpec{ref, ref}}}
	}
	ctx, row := a.withTask(context.Background(), "verify", "row", n.size)
	defer row.End()
	_, k := a.withTask(ctx, "build", "halves@40", n.size)
	defer k.End()
	in := &nodeInput{n: n.inputs[0]}
	k.layGhosts(map[*nodeInput]span{in: {0, n.size / 2}})
	got := a.Chunks(nil)
	c := got[len(got)-1]
	if len(got) != 3 || c.State != ChunkWaiting || c.Under != k.id || c.Len != 1<<40 || c.Below == nil {
		t.Fatalf("%+v", got)
	}
	seen, deep := map[uint64]bool{}, 0
	for b := c.Below; ; b = b.Kids[0].Build {
		seen[b.ID] = true
		if deep++; !slices.Equal(b.Ends, []int64{b.Total / 2, b.Total}) {
			t.Errorf("%s ends at %v", b.Name, b.Ends)
		}
		if len(b.Kids) == 0 {
			break
		}
		if len(b.Kids) != 2 || b.Kids[0].Build != b.Kids[1].Build || b.Kids[1].At != b.Total/2 || b.Kids[1].Len != b.Total/2 {
			t.Fatalf("%s: %+v", b.Name, b.Kids)
		}
	}
	if len(seen) != 40 || deep != 40 {
		t.Errorf("%d builds, %d deep, want 40", len(seen), deep)
	}

	// Begun, what is under it is there, waiting on its own.
	_, begun := a.withTask(placeIn(context.WithValue(ctx, taskKey{}, k), 0, 1<<40), "build", "halves@39", 1<<40)
	defer begun.End()
	begun.chunks.Load().set(0, ChunkDone)
	var under []string
	for _, c := range a.Chunks(nil) {
		if c.Under == begun.id {
			under = append(under, fmt.Sprint(c.Name, " ", c.At, " ", c.State, " ", c.States))
		}
	}
	if want := []string{"halves@38 0 4 []", "halves@38 549755813888 0 [0 0]"}; !slices.Equal(under, want) {
		t.Errorf("under it %q, want %q", under, want)
	}
}

func TestForetell(t *testing.T) {
	a := &Archive{archive: &archive{}}
	_, k := a.withTask(context.Background(), "analyze", "zip", 100)
	defer k.End()
	m := newChunkMap()
	k.setChunks(m)
	m.foretell([]int64{4, 40, 40, 60, 100})
	for _, tt := range []struct {
		add    int64
		ends   []int64
		states []ChunkState
	}{
		{0, []int64{4, 40, 60, 100}, []ChunkState{0, 0, 0, 0}},
		{5, []int64{5, 40, 60, 100}, []ChunkState{ChunkDone, 0, 0, 0}}, // not quite where it was thought to end
		{30, []int64{5, 35, 40, 60, 100}, []ChunkState{ChunkDone, ChunkDone, 0, 0, 0}},
		{65, []int64{5, 35, 100}, []ChunkState{ChunkDone, ChunkDone, ChunkDone}},
	} {
		if tt.add > 0 {
			m.set(m.add(tt.add), ChunkDone)
		}
		if c := a.Chunks(nil)[0]; !slices.Equal(c.Ends, tt.ends) || !slices.Equal(c.States, tt.states) {
			t.Errorf("%d more: %v %v, want %v %v", tt.add, c.Ends, c.States, tt.ends, tt.states)
		}
	}
	many := make([]int64, 3*maxForetold+1)
	for i := range many {
		many[i] = int64(i + 1)
	}
	m = newChunkMap()
	if m.foretell(many); len(m.ahead) > maxForetold || m.ahead[len(m.ahead)-1] != int64(len(many)) {
		t.Errorf("%d foretold, to %d", len(m.ahead), m.ahead[len(m.ahead)-1])
	}
	m = newChunkMap()
	m.foretell(nil)
}

func TestCoarse(t *testing.T) {
	const w, a, d, r = ChunkWaiting, ChunkActive, ChunkDone, ChunkReused
	m := newChunkMap()
	for i, s := range []ChunkState{d, d, r, r, d, r, w, w, d, w, a} {
		m.add(int64(i + 1))
		m.set(i, s)
	}
	for _, tt := range []struct {
		n, per int
		ends   []int64
		states []ChunkState
	}{
		{11, 1, []int64{1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66}, []ChunkState{d, d, r, r, d, r, w, w, d, w, a}},
		{6, 2, []int64{3, 10, 21, 36, 55, 66}, []ChunkState{d, r, d, w, a, a}},
		{2, 6, []int64{21, 66}, []ChunkState{d, a}},
		{1, 11, []int64{66}, []ChunkState{a}},
	} {
		if c := m.coarse(tt.n); c.per != tt.per || !slices.Equal(c.ends, tt.ends) || !slices.Equal(c.states, tt.states) || c.end != 66 {
			t.Errorf("in %d: %d a cell, %v %v", tt.n, c.per, c.ends, c.states)
		}
	}
	for s, want := range map[span]bool{{0, 1}: true, {0, 21}: true, {5, 7}: true, {15, 22}: false, {21, 28}: false, {36, 45}: true, {55, 66}: false} {
		if m.passed(s) != want {
			t.Errorf("%v passed: %v", s, !want)
		}
	}
}

// encoded is a child's bytes, which lie at in of.
type encoded struct {
	io.ReaderAt
	of io.ReaderAt
	at []Piece
}

func (e encoded) Placed() (io.ReaderAt, []Piece) { return e.of, e.at }

// TestShowFiles: a file is as its child is, whole or in pieces, and what is between by what is said of it.
func TestShowFiles(t *testing.T) {
	const w, x, d = ChunkWaiting, ChunkActive, ChunkDone
	obj := &fileObject{src: &source{ReaderAt: bytes.NewReader(make([]byte, 100)), size: 100}, d: Digests{Size: 100}}
	files := []Piece{{10, 20}, {30, 5}, {50, 10}, {60, 10}}
	section := func(r io.ReaderAt, off, n int64) io.Reader { return io.NewSectionReader(r, off, n) }
	for _, tt := range []struct {
		name  string
		kind  string
		least int64
		do    func(k *Task, between func(from, to int64))
		want  []ChunkState // [0,10) 10-30 30-35 35-50 50-60 60-70 70-100
	}{
		{"to come", "analyze", 0, func(*Task, func(from, to int64)) {}, []ChunkState{w, w, w, w, w, w, w}},
		{"one under way, in pieces", "analyze", 0, func(k *Task, _ func(from, to int64)) {
			k.showChild(section(NewPieces(obj, []Piece{{50, 10}, {-1, 7}, {10, 20}}), 0, 37), obj, x)
		}, []ChunkState{w, x, w, w, x, w, w}},
		{"of adjacent pieces", "analyze", 0, func(k *Task, _ func(from, to int64)) {
			k.showChild(section(NewPieces(obj, []Piece{{50, 10}, {60, 10}}), 0, 20), obj, d)
		}, []ChunkState{w, w, w, w, d, d, w}},
		{"part of a file, and of another object", "analyze", 0, func(k *Task, _ func(from, to int64)) {
			k.showChild(section(obj, 12, 18), obj, d)
			k.showChild(section(obj, 0, 9), obj, d)
			k.showChild(section(bytes.NewReader(make([]byte, 100)), 50, 10), obj, d)
		}, []ChunkState{w, w, w, w, w, w, w}},
		{"compressed, where it says", "analyze", 0, func(k *Task, _ func(from, to int64)) {
			k.showChild(section(encoded{bytes.NewReader(nil), obj, []Piece{{10, 20}, {60, 10}}}, 0, 900), obj, x)
			k.showChild(section(encoded{bytes.NewReader(nil), bytes.NewReader(nil), []Piece{{30, 5}}}, 0, 900), obj, x)
		}, []ChunkState{w, x, w, w, w, x, w}},
		{"what is between", "analyze", 0, func(_ *Task, between func(from, to int64)) {
			between(0, 10)
			between(30, 30)
			between(35, 50)
			between(70, 100)
		}, []ChunkState{d, w, w, d, w, w, d}},
		{"of no analysis", "object", 0, func(_ *Task, between func(from, to int64)) { between(0, 10) }, nil},
		{"too small", "analyze", 101, func(_ *Task, between func(from, to int64)) { between(0, 10) }, nil},
	} {
		a := &Archive{archive: &archive{progressMin: tt.least}}
		ctx, k := a.withTask(context.Background(), tt.kind, "x", 100)
		tt.do(k, ShowFiles(ctx, 100, files))
		var got []ChunkState
		for _, c := range a.Chunks(nil) {
			got = append(got, c.States...)
			if !slices.Equal(c.Ends, []int64{10, 30, 35, 50, 60, 70, 100}) {
				t.Errorf("%s: ends %v", tt.name, c.Ends)
			}
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestCountShown: a check of a file read is shown where that is, with how many it has counted.
func TestCountShown(t *testing.T) {
	defer CountAtOnce()()
	a := &Archive{archive: &archive{progressMin: 1 << 40}}
	ctx, _ := a.withTask(context.Background(), "ingest", "x", 100)
	ctx, an := a.withTask(ctx, "analyze", "zip@2", 100)
	an.setChunks(newChunkMap())
	count, end := a.countLate(placeIn(ctx, 10, 30), Hash{1})
	count(5)
	count(7)
	got := a.Chunks(nil)
	if len(got) != 3 || got[2].Under != an.id || got[2].At != 10 || got[2].Len != 30 || got[2].Front != 12 || got[2].Total != 0 {
		t.Errorf("%+v", got)
	}
	end()
	if got = a.Chunks(nil); len(got) != 3 || got[2].State != ChunkDone || got[2].Front != 12 || got[2].Total != 12 || got[2].Unit != "recipes" {
		t.Errorf("ended: %+v", got)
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

// TestPackTally: what became of a pack's blobs is known by cell, merged or not, by byte, and in all,
// each blob's once.
func TestPackTally(t *testing.T) {
	for _, tt := range []struct {
		merges int
		cells  []PackedCell
	}{
		{0, []PackedCell{{Delta: 10, Kept: 3}, {Alone: 20}, {Whole: 30}, {Tried: 40}, {}, {}}},
		{1, []PackedCell{{Delta: 10, Kept: 3, Alone: 20}, {Whole: 30, Tried: 40}, {}}},
	} {
		for _, before := range []int{0, 2, 4} { // settled before it is merged
			a := &Archive{archive: &archive{}}
			_, task := a.withTask(context.Background(), "packing", "", 210)
			blobs, sizes, m := []Hash{}, map[Hash]int64{}, newChunkMap()
			for i := range 6 {
				h := Hash{byte(i + 1)}
				blobs, sizes[h] = append(blobs, h), int64(10*(i+1))
				m.add(sizes[h])
			}
			p := newPackTally(blobs, sizes, m)
			task.setChunks(m)
			task.packed.Store(p)
			for i, o := range []PackOutcome{PackDelta, PackAlone, PackWhole, PackTried} {
				if i == before {
					for range tt.merges {
						m.merge()
					}
				}
				var base Hash
				var kept int64
				if o == PackDelta {
					base, kept = Hash{9}, 3
				}
				p.settle(blobs[i], o, base, kept)
				p.settle(blobs[i], PackWhole, Hash{}, 0)
			}
			p.settle(Hash{99}, PackWhole, Hash{}, 0)
			if before == 4 {
				for range tt.merges {
					m.merge()
				}
			}
			if got := a.Chunks(nil)[0].Packed; !slices.Equal(got, tt.cells) {
				t.Errorf("merged %d times after %d: %v, want %v", tt.merges, before, got, tt.cells)
			}
			if got, want := *a.Ops()[0].Packed, (PackTotals{Deltas: 1, Was: 10, Now: 3, Whole: 2, Tried: 1}); got != want {
				t.Errorf("in all %+v, want %+v", got, want)
			}
			for _, at := range []struct {
				off  int64
				want PackedBlob
			}{
				{0, PackedBlob{Hash{1}, 10, PackDelta, Hash{9}, 3}}, {9, PackedBlob{Hash{1}, 10, PackDelta, Hash{9}, 3}},
				{10, PackedBlob{Hash{2}, 20, PackAlone, Hash{}, 0}}, {209, PackedBlob{Hash{6}, 60, PackPending, Hash{}, 0}},
				{-1, PackedBlob{}}, {210, PackedBlob{}},
			} {
				if got, ok := a.PackedAt(task.id, at.off); got != at.want || ok != (at.want != PackedBlob{}) {
					t.Errorf("at %d: %+v, %v, want %+v", at.off, got, ok, at.want)
				}
			}
			task.End()
			if _, ok := a.PackedAt(task.id, 0); ok {
				t.Error("a pack that ended has a blob")
			}
		}
	}
}

// TestJoinFront: a gap is one chunk, however large, so how far into it a join has got is told.
func TestJoinFront(t *testing.T) {
	a := New(earlyStore{}, NewRegistry(), WithProgressMin(0))
	n := int64(len(zeroes))
	ctx, k := a.withTask(context.Background(), "join", "x", 4*n)
	defer k.End()
	var got []TaskChunks
	proof := func(r io.Reader) error {
		// A byte of the third write: the two before it are counted.
		_, err := io.CopyN(io.Discard, r, 2*n+1)
		got = a.Chunks(nil)
		return err
	}
	if _, _, err := a.readParts(ctx, joinSet{parts: []Digests{{Size: n}, {Size: 3 * n}}, proof: proof}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Front != 2*n || !slices.Equal(got[0].States, []ChunkState{ChunkDone, ChunkActive}) {
		t.Errorf("%+v, want the first done and written to %d", got, 2*n)
	}
}
