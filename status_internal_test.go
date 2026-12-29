package reassemble

import (
	"reflect"
	"testing"
)

func TestOpsOf(t *testing.T) {
	task := func(id, parent uint64, kind, name string, done, total int64) TaskStatus {
		return TaskStatus{ID: id, Parent: parent, Kind: kind, Name: name, Unit: "bytes", Done: done, Total: total}
	}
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
