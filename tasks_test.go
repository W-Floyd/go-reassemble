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
