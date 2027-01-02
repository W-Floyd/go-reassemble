package reassemble

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"slices"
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
		// read is how far the blob is read in order, after a read of its last 10 bytes
		read int64
	}{
		{"nothing reported", func(context.Context) []*Task { return nil }, 0, 0},
		{"read halfway, no children", func(ctx context.Context) []*Task {
			Report(ctx, 50, 0)
			return nil
		}, 0.5, 0},
		{"decrypted at once, child a quarter through", func(ctx context.Context) []*Task {
			actx, an := StartTask(ctx, "analyze", "aes@1", 100)
			an.Set(100, 0)
			cctx, child := StartTask(actx, "object", "plain", 100)
			child.Set(100, 0)
			_, can := StartTask(cctx, "analyze", "ext4@2", 100)
			can.Set(25, 0)
			return []*Task{can, child, an}
		}, 0.25, 0},
		{"container read halfway, one of two members done", func(ctx context.Context) []*Task {
			Report(ctx, 50, 0)
			_, m1 := StartTask(ctx, "object", "a", 25)
			m1.End()
			_, m2 := StartTask(ctx, "object", "b", 25)
			return []*Task{m2}
		}, 0.25, 0},
		{"container read halfway, a streamed member done, one sized unread", func(ctx context.Context) []*Task {
			Report(ctx, 50, 0)
			_, m1 := StartTask(ctx, "object", "a", 0)
			m1.Add(25)
			m1.End()
			_, m2 := StartTask(ctx, "object", "b", 25)
			return []*Task{m2}
		}, 0.25, 0},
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
		}, 0.25, 0},
		// Credit only rises: one counted done before its work began would stay so.
		{"a member read through, its analysis yet to start", func(ctx context.Context) []*Task {
			actx, an := StartTask(ctx, "analyze", "zip@1", 100)
			mctx, m := StartTask(actx, "object", "a", 100)
			Report(mctx, 100, 0)
			return []*Task{m, an}
		}, 0, 0},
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
		}, 0.5, 0},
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
		}, 0.25, 0},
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
		}, 0.75, 0},
		// 10 bytes that cost 110: 90 of 200, then 145, then all but nothing.
		{"the rest done, what costs most just begun", func(ctx context.Context) []*Task {
			actx, an := StartTask(ctx, "analyze", "kimage@1", 100)
			_, rest := StartTask(actx, "object", "rest", 90)
			rest.End()
			mctx, m := StartTask(actx, "object", "a.xz", 10)
			Report(mctx, 10, 0)
			xctx, x := StartTask(mctx, "analyze", "xz@1", 10)
			ReportBehind(xctx, 0, 10)
			ReportCost(xctx, 110)
			return []*Task{x, m, an}
		}, 0.45, 0},
		{"what costs most halfway", func(ctx context.Context) []*Task {
			actx, an := StartTask(ctx, "analyze", "kimage@1", 100)
			_, rest := StartTask(actx, "object", "rest", 90)
			rest.End()
			mctx, m := StartTask(actx, "object", "a.xz", 10)
			xctx, x := StartTask(mctx, "analyze", "xz@1", 10)
			ReportCost(xctx, 110)
			ReportBehind(xctx, 5, 10)
			return []*Task{x, m, an}
		}, 0.725, 0},
		{"a cost under its size changes nothing", func(ctx context.Context) []*Task {
			actx, an := StartTask(ctx, "analyze", "zip@1", 100)
			mctx, m := StartTask(actx, "object", "a", 100)
			xctx, x := StartTask(mctx, "analyze", "xz@1", 100)
			ReportCost(xctx, 7)
			ReportBehind(xctx, 50, 100)
			return []*Task{x, m, an}
		}, 0.5, 0},
		{"decoded to more than it was, halfway through that", func(ctx context.Context) []*Task {
			actx, an := StartTask(ctx, "analyze", "gzip@1", 100)
			pctx, plain := StartTask(actx, "object", "plain", 300)
			Report(pctx, 300, 0)
			tctx, tar := StartTask(pctx, "analyze", "tar@1", 300)
			ReportBehind(tctx, 150, 300)
			return []*Task{tar, plain, an}
		}, 0.5, 0},
		// An analyzer that emits nothing (a locked member tried against every key) has no
		// tree to show: how far its blob is read in order is its credit.
		{"an analyzer reads its blob, nothing emitted", func(ctx context.Context) []*Task {
			_, an := StartTask(ctx, "analyze", "zipcrypto@1", 100)
			return []*Task{an}
		}, 0.4, 40},
		{"a container read by its directory alone", func(ctx context.Context) []*Task {
			_, an := StartTask(ctx, "analyze", "zip@1", 100)
			return []*Task{an}
		}, 0, 0},
		{"read in order counts no more than its tree", func(ctx context.Context) []*Task {
			Report(ctx, 50, 0)
			return nil
		}, 0.5, 20},
		{"members found unread count nothing", func(ctx context.Context) []*Task {
			_, m := StartTask(ctx, "object", "a", 30)
			_, n := StartTask(ctx, "pages", "b", 0)
			return []*Task{m, n}
		}, 0, 0},
	} {
		a := &Archive{archive: &archive{}}
		a.progressEvery.Store(int64(time.Hour))
		WithLogger(discardLog)(a)
		h := Hash{1}
		prog := newProgress(a, "rescanning", []Hash{h}, map[Hash]int64{h: 100})
		prog.begin(h)
		ctx, top := a.withTask(context.Background(), "object", "x", 100)
		prog.track(h, top)
		started := tc.build(ctx)
		r := prog.readerAt(h, bytes.NewReader(make([]byte, 100)))
		r.ReadAt(make([]byte, 10), 90)
		for off := int64(0); off < tc.read; off += 10 {
			r.ReadAt(make([]byte, 10), off)
		}
		if got := a.workDone([]*Task{top})[top]; got > tc.want+0.001 || tc.read == 0 && got < tc.want-0.001 {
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

// TestTasksAsPassesStart asks for tasks, and for them from an observer, as passes start.
func TestTasksAsPassesStart(t *testing.T) {
	var a *Archive
	a = &Archive{archive: &archive{}}
	a.progressEvery.Store(int64(time.Microsecond))
	WithLogger(discardLog)(a)
	WithObserver(func(Event) { a.Tasks() })(a)
	quit, gone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(gone)
		for {
			select {
			case <-quit:
				return
			default:
				a.Tasks()
			}
		}
	}()
	for range 200 {
		prog := newProgress(a, "packing", []Hash{{1}}, map[Hash]int64{{1}: 100})
		prog.estimateBy(func() (time.Duration, []slog.Attr) { return time.Hour, nil })
		sp, _ := a.startStream(t.Context(), "ingest", "x", 100, nil)
		if ts := a.Tasks(); !slices.ContainsFunc(ts, func(s TaskStatus) bool { return s.Kind == "packing" && s.ETA == time.Hour }) {
			t.Fatalf("no estimate in %+v", ts)
		}
		sp.stop()
		prog.stop()
	}
	close(quit)
	<-gone
}

// TestPassOfOneTimeLeft has a pass over one object take its time left from how far it has got: half
// of 10 GB at once is not the minutes 10 GB is assumed to take.
func TestPassOfOneTimeLeft(t *testing.T) {
	for _, tt := range []struct {
		n       int
		assumed bool
		blobs   int64 // counted: of one there is nothing to count
	}{{1, false, 0}, {2, true, 2}} {
		a := &Archive{archive: &archive{jobs: 1}}
		a.progressEvery.Store(int64(time.Hour))
		WithLogger(discardLog)(a)
		items := []Hash{{1}, {2}}[:tt.n]
		first := true
		if err := concurrently(t.Context(), a, "joining", items, func(h Hash) Hash { return h }, map[Hash]int64{{1}: 10e9, {2}: 10e9}, func(Hash) string { return "" }, func(a *Archive, h Hash, prog *progress, _ *idlePool) error {
			s := prog.task.status(time.Now())
			if !first {
				if s.BlobsDone != 1 || s.Blobs != tt.blobs {
					t.Errorf("of %d: %d of %d blobs, after one", tt.n, s.BlobsDone, s.Blobs)
				}
				return nil
			}
			first = false
			if s.BlobsDone != 0 || s.Blobs != tt.blobs {
				t.Errorf("of %d: %d of %d blobs, before any", tt.n, s.BlobsDone, s.Blobs)
			}
			_, o := a.withTask(objParent(t.Context(), prog, false, h), "object", "x", 10e9)
			defer o.End()
			prog.track(h, o)
			o.Set(5e9, 0)
			time.Sleep(time.Millisecond)
			prog.log() // as every few seconds
			left := prog.task.status(time.Now()).ETA
			if left <= 0 || (left > 30*time.Second) != tt.assumed {
				t.Errorf("of %d: %v left", tt.n, left)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestEnded: how far each row had got is there once it ends, and no other task is.
func TestEnded(t *testing.T) {
	a := &Archive{archive: &archive{progressMin: 1 << 40}}
	pass, pt := a.withTask(t.Context(), "joining", "", 100)
	part, x := a.withTask(pass, "object", "x", 100)
	_, under := a.withTask(part, "build", "b", 100)
	_, short := a.withTask(t.Context(), "verify", "v", 100)
	for _, tt := range []struct {
		t    *Task
		done int64
	}{{under, 100}, {x, 99}, {short, 99}, {pt, 40}} { // a pass's part is held at 99% until it ends
		tt.t.Set(tt.done, 0)
		tt.t.End()
	}
	var got []string
	for _, s := range a.Ended() {
		got = append(got, fmt.Sprintf("%s %s %d of %d", s.Kind, s.Name, s.Done, s.Total))
	}
	if want := []string{"object x 100 of 100", "verify v 99 of 100", "joining  40 of 100"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
	for range 2 * maxEnded {
		_, k := a.withTask(t.Context(), "gc", "last", 1)
		k.End()
	}
	if got := a.Ended(); len(got) != maxEnded || got[0].Name != "last" {
		t.Errorf("%d kept, from %s", len(got), got[0].Name)
	}
	pass, pt = a.withTask(t.Context(), "joining", "", 100)
	for range 2 * maxEnded {
		_, k := a.withTask(pass, "object", "part", 1)
		k.End()
	}
	pt.End()
	count := map[string]int{}
	for _, s := range a.Ended() {
		count[s.Name]++
	}
	if count["last"] != 31 || count["part"] != 32 || count[""] != 1 {
		t.Errorf("after a pass of many parts, kept %v", count)
	}
}
