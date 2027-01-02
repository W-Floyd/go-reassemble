package reassemble

import (
	"math"
	"reflect"
	"testing"
	"testing/synctest"
	"time"
)

func TestOpsOf(t *testing.T) {
	task := func(id, parent uint64, kind, name string, done, total int64) TaskStatus {
		return TaskStatus{ID: id, Parent: parent, Kind: kind, Name: name, Unit: "bytes", Done: done, Total: total, gateFor: math.MaxInt64}
	}
	timed := func(t TaskStatus) TaskStatus {
		t.ETA, t.Rate, t.RateOver = time.Minute, 2.5, 40*time.Second
		return t
	}
	staged := func(t TaskStatus) TaskStatus { t.stages = true; return t }
	tiny := func(t TaskStatus) TaskStatus { t.small = true; return t }
	behind := func(t TaskStatus) TaskStatus { t.behind = true; return t }
	gated := func(t TaskStatus, waits, holds int, since time.Duration) TaskStatus {
		t.gateWaits, t.gateHolds, t.gateFor = waits, holds, since
		return t
	}
	counted := func(t TaskStatus, done, of int64) TaskStatus { t.BlobsDone, t.Blobs = done, of; return t }
	elsewhere := func(t TaskStatus, d time.Duration) TaskStatus { t.elsewhere = d; return t }
	step := func(kind, name string, done, total int64) *Step {
		return &Step{Kind: kind, Name: name, Unit: "bytes", Done: done, Total: total}
	}
	for _, tt := range []struct {
		name  string
		tasks []TaskStatus
		want  []OpStatus // but for ID, Op, Object, Unit, Done and Total
	}{
		{"nothing", nil, nil},
		{"alone", []TaskStatus{task(1, 0, "ingest", "x", 5, 100)}, []OpStatus{{}}},
		{"the deepest that has got anywhere", []TaskStatus{
			task(1, 0, "ingest", "x.gz", 0, 0), task(2, 1, "analyze", "gzip@1", 0, 9), task(3, 2, "object", "x", 7, 0), task(4, 3, "analyze", "tar@2", 0, 0),
		}, []OpStatus{{Step: step("object", "x", 7, 0)}}},
		{"but first one whose total is known", []TaskStatus{
			task(1, 0, "ingest", "x.gz", 9, 9), task(2, 1, "analyze", "deflate@1", 4, 9), task(3, 2, "object", "x", 7, 0), task(4, 3, "index", "x", 5, 5),
		}, []OpStatus{{Step: step("analyze", "deflate@1", 4, 9), Finishing: &Finishing{Indexes: 1, Done: 5, Total: 5}}}},
		{"or else the deepest, of the newest", []TaskStatus{
			task(1, 0, "verify", "x", 0, 0), task(2, 1, "build", "old", 5, 9), task(3, 1, "build", "new", 0, 9), task(4, 3, "build", "under", 0, 0),
		}, []OpStatus{{Step: step("build", "under", 0, 0)}}},
		{"timed", []TaskStatus{timed(task(1, 0, "ingest", "x", 5, 100))}, []OpStatus{{ETA: time.Minute, Rate: 2.5, RateOver: 40 * time.Second}}},
		{"its reading's time left is not that of finishing", []TaskStatus{timed(task(1, 0, "ingest", "x", 99, 100)), task(2, 1, "check", "cat@1", 5, 9)},
			[]OpStatus{{Rate: 2.5, RateOver: 40 * time.Second, Step: step("check", "cat@1", 5, 9), Finishing: &Finishing{Checks: 1, Done: 5, Total: 9}}}},
		{"few bytes, just begun", []TaskStatus{task(1, 0, "ingest", "x", 1, 99), task(2, 1, "check", "cat@1", 5, 9)}, []OpStatus{{Step: step("check", "cat@1", 5, 9)}}},
		{"few bytes, read to their end", []TaskStatus{task(1, 0, "ingest", "x", 98, 99), task(2, 1, "check", "cat@1", 5, 9)},
			[]OpStatus{{Step: step("check", "cat@1", 5, 9), Finishing: &Finishing{Checks: 1, Done: 5, Total: 9}}}},
		{"one byte, just begun", []TaskStatus{task(1, 0, "ingest", "x", 0, 1), task(2, 1, "check", "cat@1", 5, 9)}, []OpStatus{{Step: step("check", "cat@1", 5, 9)}}},
		{"149 of 199 bytes", []TaskStatus{task(1, 0, "ingest", "x", 149, 199), task(2, 1, "check", "cat@1", 5, 9)}, []OpStatus{{Step: step("check", "cat@1", 5, 9)}}},
		{"as many bytes as there can be, just begun", []TaskStatus{task(1, 0, "ingest", "x", 1, math.MaxInt64), task(2, 1, "check", "cat@1", 5, 9)}, []OpStatus{{Step: step("check", "cat@1", 5, 9)}}},
		{"98%, checking", []TaskStatus{task(1, 0, "ingest", "x", 9899, 10000), task(2, 1, "check", "cat@1", 5, 9)},
			[]OpStatus{{Step: step("check", "cat@1", 5, 9)}}},
		{"read to its end", []TaskStatus{
			task(1, 0, "ingest", "x", 9900, 10000), task(2, 1, "analyze", "zip@1", 0, 0),
			task(3, 2, "object", "at work", 1, 2), task(4, 2, "object", "checked", 1, 2), task(5, 4, "analyze", "deflate@1", 0, 0),
			task(6, 5, "check", "preflate@1", 30, 40), task(7, 2, "index", "y", 60, 50), // past its total: counted as all of it
		}, []OpStatus{{Step: step("index", "y", 60, 50), Finishing: &Finishing{Objects: 1, Checks: 1, Indexes: 1, Done: 80, Total: 90}}}},
		{"read to its end, nothing begun", []TaskStatus{task(1, 0, "ingest", "x", 100, 100)}, []OpStatus{{}}},
		{"a verify at its end is not finishing", []TaskStatus{task(1, 0, "verify", "x", 100, 100), task(2, 1, "build", "cat@1", 1, 2)},
			[]OpStatus{{Step: step("build", "cat@1", 1, 2)}}},
		{"a pass, beside an ingest", []TaskStatus{
			task(1, 0, "packing", "", 10, 100), task(2, 0, "ingest", "x", 5, 100), task(3, 1, "pack", "a", 0, 50), task(4, 1, "pack", "b", 0, 50), task(5, 3, "diff", "base", 7, 50),
		}, []OpStatus{
			{Parts: []OpStatus{
				{ID: 3, Op: "pack", Object: "a", Unit: "bytes", Total: 50, Step: step("diff", "base", 7, 50)},
				{ID: 4, Op: "pack", Object: "b", Unit: "bytes", Total: 50},
			}}, {}}},
		{"a pass, its blobs counted", []TaskStatus{counted(task(1, 0, "rescanning", "", 99, 100), 7, 5000)}, []OpStatus{{BlobsDone: 7, Blobs: 5000}}},
		{"an object's stage", []TaskStatus{staged(task(1, 0, "storing", "x", 9950, 20000)), task(2, 1, "ingest", "x", 9950, 10000), task(3, 2, "check", "cat@1", 5, 9)},
			[]OpStatus{{Parts: []OpStatus{{ID: 2, Op: "ingest", Object: "x", Unit: "bytes", Done: 9950, Total: 10000, Step: step("check", "cat@1", 5, 9), Finishing: &Finishing{Checks: 1, Done: 5, Total: 9}}}}}},
		{"read to its end, its analysis behind", []TaskStatus{task(1, 0, "ingest", "x", 100, 100), task(2, 1, "object", "y", 90, 90), behind(task(3, 2, "analyze", "erofs@2", 30, 90)), behind(task(4, 2, "analyze", "xz@1", 90, 90))},
			[]OpStatus{{Step: step("analyze", "xz@1", 90, 90), Finishing: &Finishing{Objects: 1, Done: 30, Total: 90}}}},
		{"all waiting for idle cores", []TaskStatus{timed(task(1, 0, "verifying", "x", 5, 100)), gated(task(2, 1, "verify", "x", 5, 100), 2, 0, 3*time.Second)},
			[]OpStatus{{Rate: 2.5, RateOver: 40 * time.Second, Waiting: true, Step: step("verify", "x", 5, 100)}}},
		{"waiting not for long", []TaskStatus{timed(task(1, 0, "verifying", "x", 5, 100)), gated(task(2, 1, "verify", "x", 5, 100), 2, 0, 3*time.Second-1)},
			[]OpStatus{{ETA: time.Minute, Rate: 2.5, RateOver: 40 * time.Second, Step: step("verify", "x", 5, 100)}}},
		{"some waiting, some not", []TaskStatus{gated(timed(task(1, 0, "aliases", "x", 5, 100)), 3, 0, time.Minute), gated(task(2, 1, "alias", "y", 5, 100), 0, 1, time.Minute)},
			[]OpStatus{{ETA: time.Minute, Rate: 2.5, RateOver: 40 * time.Second, Step: step("alias", "y", 5, 100)}}},
		{"one has just had its turn", []TaskStatus{gated(timed(task(1, 0, "aliases", "x", 5, 100)), 3, 0, time.Minute), gated(task(2, 1, "alias", "y", 5, 100), 0, 0, time.Second)},
			[]OpStatus{{ETA: time.Minute, Rate: 2.5, RateOver: 40 * time.Second, Step: step("alias", "y", 5, 100)}}},
		{"waiting for another's work", []TaskStatus{timed(task(1, 0, "verifying", "x", 5, 100)), elsewhere(task(2, 1, "verify", "x", 5, 100), 3*time.Second)},
			[]OpStatus{{Rate: 2.5, RateOver: 40 * time.Second, Elsewhere: true, Step: step("verify", "x", 5, 100)}}},
		{"for another's work, not for long", []TaskStatus{timed(elsewhere(task(1, 0, "verify", "x", 5, 100), 3*time.Second-1))},
			[]OpStatus{{ETA: time.Minute, Rate: 2.5, RateOver: 40 * time.Second}}},
		{"for another's work, and doing its own", []TaskStatus{timed(elsewhere(task(1, 0, "verify", "x", 5, 100), time.Minute)), task(2, 1, "build", "cat@1", 1, 2)},
			[]OpStatus{{ETA: time.Minute, Rate: 2.5, RateOver: 40 * time.Second, Step: step("build", "cat@1", 1, 2)}}},
		{"for another's work, and for idle cores", []TaskStatus{timed(elsewhere(gated(task(1, 0, "verify", "x", 5, 100), 1, 0, time.Minute), time.Minute))},
			[]OpStatus{{Rate: 2.5, RateOver: 40 * time.Second, Waiting: true}}},
		{"but for what is too small to report", []TaskStatus{task(1, 0, "verify", "x", 5, 100), tiny(task(2, 1, "build", "cat@1", 1, 2))}, []OpStatus{{}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := opsOf(tt.tasks)
			i := 0
			for _, k := range tt.tasks {
				if k.Parent == 0 && i < len(tt.want) {
					w := &tt.want[i]
					w.ID, w.Op, w.Object, w.Unit, w.Done, w.Total = k.ID, k.Kind, k.Name, k.Unit, k.Done, k.Total
					i++
				}
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

// TestOpsRate checks a top task's rate, and a part's, by a clock of its own.
func TestOpsRate(t *testing.T) {
	type at struct {
		after time.Duration // the last
		done  int64
		ask   bool // for the ops, which must change nothing
		rate  float64
		over  time.Duration
	}
	const s = time.Second
	for _, tt := range []struct {
		name  string
		from  int64 // an earlier run's
		steps []at
	}{
		{"not known at first", 0, []at{{after: 29 * s, done: 290, ask: true}, {after: s, done: 300, ask: true, rate: 10, over: 30 * s}}},
		{"nobody asked", 0, []at{{after: 40 * s, done: 400}, {after: 40 * s, done: 1600, ask: true, rate: 20, over: 80 * s}}},
		{"an earlier run's is not counted", 5000, []at{{after: 40 * s, done: 5400, ask: true, rate: 10, over: 40 * s}}},
		{"stalled", 0, []at{{after: 31 * s, done: 3100}, {after: 60 * s, done: 3100, ask: true, rate: 3100.0 / 86, over: 86 * s}, {after: 40 * s, done: 3100, ask: true, over: 86 * s}}},
		{"work taken back", 0, []at{{after: 41 * s, done: 4100}, {after: 10 * s, done: 1000}, {after: 9 * s, done: 1900, ask: true, rate: 5000.0 / 60, over: 60 * s}}},
		{"credited once a minute", 0, []at{{after: 61 * s, done: 6000}, {after: 58 * s, done: 6000, ask: true, rate: 6000.0 / 89, over: 89 * s}, {after: 3 * s, done: 12000, ask: true, rate: 12000.0 / 87, over: 87 * s}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := &Archive{archive: &archive{progressMin: math.MaxInt64}}
				top := a.startTask(0, "rescanning", "", 1<<20)
				part := a.startTask(top.id, "object", "x", 1<<20)
				defer func() { part.End(); top.End(); time.Sleep(rateEvery) }()
				top.startAt(tt.from)
				part.startAt(tt.from)
				for i, st := range tt.steps {
					time.Sleep(st.after)
					top.Set(st.done, 0)
					part.Set(st.done, 0)
					if !st.ask {
						continue
					}
					op := a.Ops()[0]
					for _, o := range []OpStatus{op, op.Parts[0]} {
						if math.Abs(o.Rate-st.rate) > 1e-9 || o.RateOver != st.over {
							t.Errorf("step %d: %s: %v a second over %v, want %v over %v", i, o.Op, o.Rate, o.RateOver, st.rate, st.over)
						}
					}
				}
			})
		})
	}
}
