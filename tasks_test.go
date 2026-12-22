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
			cctx, child := StartTask(actx, "object", "plain", 100)
			child.Set(100, 0)
			_, can := StartTask(cctx, "analyze", "ext4@2", 100)
			can.Set(25, 0)
			return []*Task{can, child, an}
		}, 0.25},
		{"container read halfway, one of two members done", func(ctx context.Context) []*Task {
			Report(ctx, 50, 0)
			_, m1 := StartTask(ctx, "object", "a", 25)
			m1.End()
			_, m2 := StartTask(ctx, "object", "b", 25)
			return []*Task{m2}
		}, 0.25},
		{"container read halfway, a streamed member done, one sized unread", func(ctx context.Context) []*Task {
			Report(ctx, 50, 0)
			_, m1 := StartTask(ctx, "object", "a", 0)
			m1.Add(25)
			m1.End()
			_, m2 := StartTask(ctx, "object", "b", 25)
			return []*Task{m2}
		}, 0.25},
		// The live shape: a zip's analyzer reads its directory, not its object in order, so
		// the object's frontier stays at its head while members are worked on.
		{"zip read by its directory, one of two members halfway", func(ctx context.Context) []*Task {
			Report(ctx, 1, 0)
			actx, an := StartTask(ctx, "analyze", "zip@1", 100)
			mctx, m1 := StartTask(actx, "object", "a", 50)
			Report(mctx, 50, 0)
			dctx, d := StartTask(mctx, "analyze", "deflate@1", 50)
			ReportBehind(dctx, 25, 50)
			_, m2 := StartTask(actx, "object", "b", 50)
			return []*Task{d, m1, m2, an}
		}, 0.25},
		// Credit only rises: one counted done before its work began would stay so.
		{"a member read through, its analysis yet to start", func(ctx context.Context) []*Task {
			actx, an := StartTask(ctx, "analyze", "zip@1", 100)
			mctx, m := StartTask(actx, "object", "a", 100)
			Report(mctx, 100, 0)
			return []*Task{m, an}
		}, 0},
		{"decrypted, its zip's one member halfway through its analysis", func(ctx context.Context) []*Task {
			actx, an := StartTask(ctx, "analyze", "ccnc@1", 100)
			pctx, plain := StartTask(actx, "object", "plain", 100)
			Report(pctx, 1, 0)
			zctx, zip := StartTask(pctx, "analyze", "zip@1", 100)
			mctx, m := StartTask(zctx, "object", "a", 100)
			Report(mctx, 100, 0)
			dctx, d := StartTask(mctx, "analyze", "deflate@1", 100)
			ReportBehind(dctx, 50, 100)
			return []*Task{d, m, zip, plain, an}
		}, 0.5},
		// rankflate: its plain text is stored as it decodes, analyzed only once whole.
		{"a stream analyzed halfway, its plain text stored as decoded", func(ctx context.Context) []*Task {
			actx, an := StartTask(ctx, "analyze", "zip@1", 100)
			mctx, m := StartTask(actx, "object", "a", 100)
			Report(mctx, 100, 0)
			dctx, d := StartTask(mctx, "analyze", "deflate@1", 100)
			ReportBehind(dctx, 50, 100)
			_, plain := StartTask(dctx, "object", "plain", 0)
			plain.Add(300)
			return []*Task{plain, d, m, an}
		}, 0.25},
		// Its plain text's size then becomes known: four times the stream's, it weighs only as much.
		{"a stream analyzed, its plain text's analysis halfway", func(ctx context.Context) []*Task {
			actx, an := StartTask(ctx, "analyze", "zip@1", 100)
			mctx, m := StartTask(actx, "object", "a", 100)
			Report(mctx, 100, 0)
			dctx, d := StartTask(mctx, "analyze", "deflate@1", 100)
			ReportBehind(dctx, 100, 100)
			pctx, plain := StartTask(dctx, "object", "plain", 400)
			plain.Set(400, 400)
			ectx, e := StartTask(pctx, "analyze", "ext4@2", 400)
			Report(ectx, 200, 0)
			return []*Task{e, plain, d, m, an}
		}, 0.75},
		{"decoded to more than it was, halfway through that", func(ctx context.Context) []*Task {
			actx, an := StartTask(ctx, "analyze", "gzip@1", 100)
			pctx, plain := StartTask(actx, "object", "plain", 300)
			Report(pctx, 300, 0)
			tctx, tar := StartTask(pctx, "analyze", "tar@1", 300)
			ReportBehind(tctx, 150, 300)
			return []*Task{tar, plain, an}
		}, 0.5},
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
