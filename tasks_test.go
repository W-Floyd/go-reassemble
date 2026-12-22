package reassemble

import (
	"context"
	"testing"
	"time"
)

// Tasks nest through contexts, count their children as they start and end, report progress
// and an ETA, and leave the archive's list when they end; outside any task, reporting and
// starting subtasks do nothing.
func TestTasks(t *testing.T) {
	a := &Archive{archive: &archive{}}
	WithLogger(discardLog)(a)
	ctx, root := a.withTask(context.Background(), "ingest", "x.tar", 100)
	cctx, child := StartTask(ctx, "object", "member", 0)
	_, grand := StartTask(cctx, "analyze", "tar@1", 10)
	Report(cctx, 5, 50)
	grand.Expect(time.Hour)
	ts := a.Tasks()
	if len(ts) != 3 || ts[0].ID != root.id || ts[1].Parent != root.id || ts[2].Parent != child.id {
		t.Fatalf("tasks %+v", ts)
	}
	if ts[0].Children != 1 || ts[1].Children != 1 || ts[1].Done != 5 || ts[1].Total != 50 {
		t.Errorf("counts %+v", ts)
	}
	if ts[2].ETA <= 59*time.Minute {
		t.Errorf("an hour expected, ETA %v", ts[2].ETA)
	}
	grand.End()
	child.End()
	if ts := a.Tasks(); len(ts) != 1 || ts[0].Finished != 1 {
		t.Errorf("after ending two: %+v", ts)
	}
	root.End()
	root.End() // twice: nothing more
	if ts := a.Tasks(); len(ts) != 0 {
		t.Errorf("after ending all: %+v", ts)
	}
	bare, none := StartTask(context.Background(), "x", "y", 1)
	Report(bare, 1, 1)
	none.Add(1)
	none.End()
	if none != nil || TaskOf(bare) != nil {
		t.Error("a task outside any archive's")
	}
}

// workDone weighs a task's subtasks by their bytes, ended ones included, and scales what it
// found by how far it has read: a decrypting analyzer that read its object at once is as far
// as its child, a container read halfway at most halfway.
func TestWorkDone(t *testing.T) {
	for _, tc := range []struct {
		name string
		// build starts tasks under top (100 bytes) and returns them, to be ended after
		build func(ctx context.Context) []*Task
		want  float64
	}{
		{"nothing reported", func(context.Context) []*Task { return nil }, 0},
		{"read halfway, no children", func(ctx context.Context) []*Task {
			Report(ctx, 50, 0)
			return nil
		}, 0.5},
		{"decrypted at once, child a quarter through", func(ctx context.Context) []*Task {
			actx, an := StartTask(ctx, "analyze", "aes@1", 100)
			an.Set(100, 0)
			_, child := StartTask(actx, "object", "plain", 100)
			child.Set(25, 0)
			return []*Task{child, an}
		}, 0.25},
		{"container read halfway, one of two members done", func(ctx context.Context) []*Task {
			Report(ctx, 50, 0)
			_, m1 := StartTask(ctx, "object", "a", 30)
			m1.End()
			_, m2 := StartTask(ctx, "object", "b", 30)
			return []*Task{m2}
		}, 0.25},
		{"container read halfway, a streamed member done, one sized unread", func(ctx context.Context) []*Task {
			Report(ctx, 50, 0)
			_, m1 := StartTask(ctx, "object", "a", 0)
			m1.Add(30)
			m1.End()
			_, m2 := StartTask(ctx, "object", "b", 30)
			return []*Task{m2}
		}, 0.25},
		{"members found unread count nothing", func(ctx context.Context) []*Task {
			_, m := StartTask(ctx, "object", "a", 30)
			_, n := StartTask(ctx, "pages", "b", 0)
			return []*Task{m, n}
		}, 0},
	} {
		a := &Archive{archive: &archive{progressEvery: time.Hour}}
		WithLogger(discardLog)(a)
		h := Hash{1}
		prog := newProgress(a, "rescanning", []Hash{h}, map[Hash]int64{h: 100})
		prog.begin(h)
		ctx, top := a.withTask(context.Background(), "object", "x", 100)
		prog.track(h, top)
		started := tc.build(ctx)
		if got := a.workDone([]*Task{top})[top]; got < tc.want-0.001 || got > tc.want+0.001 {
			t.Errorf("%s: %.3f done, want %.3f", tc.name, got, tc.want)
		}
		// The pass counts it done as far, and so does the blob's own task.
		prog.log()
		if d := prog.task.status(time.Now()).Done; d != int64(tc.want*100) || top.status(time.Now()).Done < d {
			t.Errorf("%s: the pass is %d bytes done, the blob's task %d", tc.name, d, top.status(time.Now()).Done)
		}
		for _, s := range started {
			s.End()
		}
		top.End()
		prog.end(h)
		prog.stop()
		if d := prog.task.status(time.Now()).Done; d != 100 {
			t.Errorf("%s: ended, the pass is %d bytes done", tc.name, d)
		}
	}
}
