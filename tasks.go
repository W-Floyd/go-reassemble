package reassemble

import (
	"cmp"
	"context"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Task is a unit of work in flight: an ingest of an object and, under it, its analyses,
// children and builds; a pack and its blobs' diffs; a verify. Tasks nest as the work does,
// so a status page can draw the file structure being worked on with a bar for each. Code
// handed a context under a task reports through it (Report) or starts subtasks
// (StartTask); everything else about tasks is the archive's.
type Task struct {
	a      *Archive
	id     uint64
	parent uint64
	kind   string
	name   string
	unit   string // what Done and Total count: "bytes" unless set
	start  time.Time
	at     place // in its parent's object, if known

	mu       sync.Mutex
	done     int64
	from     int64 // of done, what an earlier run had done
	total    int64
	expected time.Duration                // how long it should take, if known (an opaque diff)
	eta      func() (time.Duration, bool) // set by passes with an estimator of their own
	refresh  func()                       // brings done up to date, for a pass that sums others'
	ended    bool
	behind   bool // done counts work its reads ran ahead of (ReportBehind)
	files    *filesLeft
	cost     int64 // ReportCost's
	children int   // subtasks started: what is known so far of its shape
	finished int   // of them, ended
	objects  int   // of them, objects
	// finishedBytes is the Total of its ended object subtasks: work done under it that no
	// subtask in flight shows any more.
	finishedBytes int64
	// blobsDone and blobs are TaskStatus's.
	blobsDone, blobs int64

	rate rateMeter // of done past from

	// ghosts are the tasks under it that are not under way, for Chunks: replaced, not changed. laid
	// is set once those to come are among them.
	ghosts []*ghost
	laid   bool
	stages bool   // of Stages
	toCome toCome // of a row
	// checked of toCheck recipes were proven under it (checks).
	checked, toCheck int
	small            bool // too small to report, there to be shown by Chunks alone

	// gateWaits is how much of what is under it waits for idle cores (idleGate), gateHolds how much
	// has some, and gateAt when that last changed but by one more waiting.
	gateWaits, gateHolds int
	gateAt               time.Time
	elsewhereAt          time.Time // since when it waits for what another task does; zero if it does not

	chunks atomic.Pointer[chunkMap]  // nil if not known
	packed atomic.Pointer[packTally] // a pack's
}

// TaskStatus is a snapshot of a Task, as Archive.Tasks gives it.
type TaskStatus struct {
	ID, Parent  uint64 // Parent 0: a top task
	Kind, Name  string
	Unit        string
	Done, Total int64 // Total 0: unknown
	Started     time.Time
	Elapsed     time.Duration
	Expected    time.Duration // 0: unknown
	ETA         time.Duration // 0: unknown
	Rate        float64       // as OpStatus's; of a top task and those right under one
	RateOver    time.Duration
	// Children are the subtasks started so far, Finished of them ended: a container's
	// members are found as it is read, so Children grows until the task ends.
	Children, Finished int
	// BlobsDone of Blobs are what a pass over several has done, its Done and Total being their
	// bytes: 0 of any other task. Its last bytes may be most of its blobs.
	BlobsDone, Blobs int64

	// Packed is what a pack has come to so far, nil of any other task.
	Packed *PackTotals

	stages, small, behind bool
	gateWaits, gateHolds  int
	checked, toCheck      int
	gateFor               time.Duration // since gateAt
	elsewhere             time.Duration // since elsewhereAt; 0 if it does not wait so
}

type taskKey struct{}

// place is where in the object of task of another task's lies.
type place struct {
	of     *Task
	off, n int64
}

type placeKey struct{}

// placeIn is ctx for work on [off, off+n) of the object of the task it carries: a task started
// under it, not one further down, is shown there.
func placeIn(ctx context.Context, off, n int64) context.Context {
	t := TaskOf(ctx)
	if t == nil || n <= 0 {
		return ctx
	}
	return context.WithValue(ctx, placeKey{}, place{t, off, n})
}

// placeOf is ctx's place in t's object, if it has one.
func placeOf(ctx context.Context, t *Task) place {
	if p, ok := ctx.Value(placeKey{}).(place); ok && t != nil && p.of == t {
		return p
	}
	return place{}
}

// tasks are an archive's tasks in flight.
type tasks struct {
	ended []TaskStatus // Ended's
	mu    sync.Mutex
	next  uint64
	m     map[uint64]*Task
	// sampling is whether sampleRates runs, as it does while there is a top task.
	sampling bool
}

// TaskOf is the task ctx carries, or nil.
func TaskOf(ctx context.Context) *Task {
	t, _ := ctx.Value(taskKey{}).(*Task)
	return t
}

// StartTask starts a task of kind over name, total units of work (0: unknown), under the
// task ctx carries, and returns a context carrying it. End it when done. Outside any
// archive's task it returns ctx and nil, and the nil task's methods do nothing: code that
// reports needs no check.
func StartTask(ctx context.Context, kind, name string, total int64) (context.Context, *Task) {
	parent := TaskOf(ctx)
	if parent == nil {
		return ctx, nil
	}
	t := parent.a.startTaskAt(placeOf(ctx, parent), parent.id, kind, name, "bytes", total)
	return context.WithValue(ctx, taskKey{}, t), t
}

// Report sets how far the task ctx carries has got: done of total units (total 0 keeps the
// total it has). Cheap: call it as often as is natural.
func Report(ctx context.Context, done, total int64) {
	TaskOf(ctx).Set(done, total)
}

// ReportBehind is Report for a task whose reads run ahead of its work: done of total bytes
// of its object are worked through, all of them already read. A top pass's progress counts
// read bytes still to be worked through as not done.
func ReportBehind(ctx context.Context, done, total int64) {
	t := TaskOf(ctx)
	if t == nil {
		return
	}
	t.mu.Lock()
	t.behind, t.done = true, done
	if total > 0 {
		t.total = total
	}
	t.mu.Unlock()
}

// ReportFiles is ReportBehind for an analyzer whose files are left to store: done of total bytes are
// worked through, and the rest are as the files are stored, which lie in size bytes of its object
// (Pieces, Placed). In whichever order that is: ChildAsync's waits return in another.
func ReportFiles(ctx context.Context, done, total, size int64) {
	ReportBehind(ctx, done, total)
	if t := TaskOf(ctx); t != nil {
		t.mu.Lock()
		t.files = &filesLeft{from: done, to: total, size: size}
		t.mu.Unlock()
	}
}

// filesLeft is ReportFiles', and how many of size bytes are stored.
type filesLeft struct{ from, to, size, stored int64 }

// countChild says that the child r reads, of obj, is stored.
func (t *Task) countChild(r io.Reader, obj Object) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.files
	if f == nil || f.size <= 0 {
		return
	}
	for _, p := range liesAt(r, obj) {
		if p.Off >= 0 {
			f.stored += p.Len
		}
	}
	t.done = f.from + int64(float64(f.to-f.from)*min(1, float64(f.stored)/float64(f.size)))
}

// ReportCost says that what the task ctx carries does takes as long as decomposing cost bytes
// usually does (UsualPace), for one that takes far longer than its object's size tells: a
// container is no further done than that much of it is.
func ReportCost(ctx context.Context, cost int64) {
	if t := TaskOf(ctx); t != nil {
		t.mu.Lock()
		t.cost = cost
		t.mu.Unlock()
	}
}

// gateWait says something under t, nil if none is known, starts to wait for idle cores.
func (t *Task) gateWait() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.gateWaits++; t.gateWaits == 1 {
		t.gateAt = time.Now()
	}
}

// gateMove says waits more of what is under t wait for idle cores, and holds more have them.
func (t *Task) gateMove(waits, holds int) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.gateWaits += waits
	t.gateHolds += holds
	t.gateAt = time.Now()
}

// waitElsewhere says whether t waits for what another task is doing.
func (t *Task) waitElsewhere(on bool) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.elsewhereAt = time.Time{}
	if on {
		t.elsewhereAt = time.Now()
	}
}

// UsualPace is the bytes a second that ReportCost's are taken at.
const UsualPace = priorDecomp

// owed is the bytes read but not yet worked through by tasks under top that ReportBehind.
// Their bytes are their own objects', not top's: under one stored as it is, or behind a
// gzip header, the two differ by little.
func (a *Archive) owed(top uint64) int64 {
	a.tasks.mu.Lock()
	defer a.tasks.mu.Unlock()
	var n int64
	for _, t := range a.tasks.m {
		t.mu.Lock()
		behind, owe := t.behind, max(t.total-t.done, 0)
		t.mu.Unlock()
		if !behind {
			continue
		}
		for p := t.parent; p != 0; {
			if p == top {
				n += owe
				break
			}
			u := a.tasks.m[p]
			if u == nil {
				break
			}
			p = u.parent
		}
	}
	return n
}

func (a *Archive) startTask(parent uint64, kind, name string, total int64) *Task {
	return a.startUnitTask(parent, kind, name, "bytes", total)
}

func (a *Archive) startUnitTask(parent uint64, kind, name, unit string, total int64) *Task {
	return a.startTaskAt(place{}, parent, kind, name, unit, total)
}

func (a *Archive) startTaskAt(at place, parent uint64, kind, name, unit string, total int64) *Task {
	t := &Task{a: a, parent: parent, kind: kind, name: name, unit: unit, total: total, start: time.Now(), at: at}
	t.small = kind == "build" && !a.reported(unit, total)
	t.rate.sample(t.start, 0)
	a.tasks.mu.Lock()
	if a.tasks.m == nil {
		a.tasks.m = map[uint64]*Task{}
	}
	a.tasks.next++
	t.id = a.tasks.next
	a.tasks.m[t.id] = t
	p := a.tasks.m[parent]
	if !a.tasks.sampling {
		a.tasks.sampling = true
		go a.sampleRates()
	}
	a.tasks.mu.Unlock()
	if p != nil {
		if !t.small {
			p.mu.Lock()
			p.children++
			if kind == "object" {
				p.objects++
			}
			p.mu.Unlock()
		}
		t.takeGhost(p)
	}
	if a.reported(unit, total) {
		a.observe(TaskStarted{Status: t.status(time.Now())})
	}
	return t
}

func (t *Task) setBlobs(done, of int64) {
	t.mu.Lock()
	t.blobsDone, t.blobs = done, of
	t.mu.Unlock()
}

// setETA gives t, which Tasks may be reading, an estimator of its own.
func (t *Task) setETA(eta func() (time.Duration, bool)) {
	t.mu.Lock()
	t.eta = eta
	t.mu.Unlock()
}

// setRefresh has refresh bring t up to date before each status.
func (t *Task) setRefresh(refresh func()) {
	t.mu.Lock()
	t.refresh = refresh
	t.mu.Unlock()
}

// withTask is ctx carrying a new top task, or a subtask of the one it carries.
func (a *Archive) withTask(ctx context.Context, kind, name string, total int64) (context.Context, *Task) {
	var parent uint64
	var at place
	if p := TaskOf(ctx); p != nil && p.a.archive == a.archive { // of any handle of it
		parent, at = p.id, placeOf(ctx, p)
	}
	t := a.startTaskAt(at, parent, kind, name, "bytes", total)
	return context.WithValue(ctx, taskKey{}, t), t
}

// countTask is withTask for work counted in unit (objects, recipes) rather than bytes: a
// pass over the store, reported whatever its size.
func (a *Archive) countTask(ctx context.Context, kind, name, unit string, total int64) (context.Context, *Task) {
	var parent uint64
	var at place
	if p := TaskOf(ctx); p != nil && p.a.archive == a.archive { // of any handle of it
		parent, at = p.id, placeOf(ctx, p)
	}
	t := a.startTaskAt(at, parent, kind, name, unit, total)
	return context.WithValue(ctx, taskKey{}, t), t
}

// reported is whether observers hear of a task starting and ending: a pass counted in other units,
// or one of WithProgressMin bytes or more; a tree's thousands of small members would be noise.
func (a *Archive) reported(unit string, total int64) bool {
	return unit != "bytes" || total >= a.progressMin
}

// Set sets done of total (total 0 keeps the total).
func (t *Task) Set(done, total int64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.done = done
	if total > 0 {
		t.total = total
	}
	t.mu.Unlock()
}

// startAt sets done to n, which an earlier run had done: not counted in the task's rate.
func (t *Task) startAt(n int64) {
	t.setFrom(n, n)
}

// setFrom sets done, from of which an earlier run had done.
func (t *Task) setFrom(done, from int64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.done, t.from = done, from
	t.mu.Unlock()
}

func (t *Task) startedAt() int64 {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.from
}

func (t *Task) doneNow() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.done
}

// raise sets done to n if that is more.
func (t *Task) raise(n int64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.done = max(t.done, n)
	t.mu.Unlock()
}

// Add counts n more units done.
func (t *Task) Add(n int64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.done += n
	t.mu.Unlock()
}

// grow adds n to the total: work found as it goes, such as objects queued for aliases.
func (t *Task) grow(n int64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.total += n
	t.mu.Unlock()
}

// SetUnit names what the task counts, if not bytes ("pages", "cells", "blobs").
func (t *Task) SetUnit(unit string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.unit = unit
	t.mu.Unlock()
}

// Expect says how long the task should take, for one whose progress cannot be seen.
func (t *Task) Expect(d time.Duration) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.expected = d
	t.mu.Unlock()
}

// only is whether t has had no more than one object under it: one at no known place is then all
// that t's holds, decoded.
func (t *Task) only() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.objects <= 1
}

// End ends the task.
func (t *Task) End() {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.ended {
		t.mu.Unlock()
		return
	}
	t.ended = true
	unit, total := t.unit, t.total
	if total == 0 { // streamed, its size unknown until it ended
		total = t.done
	}
	t.mu.Unlock()
	t.a.tasks.mu.Lock()
	delete(t.a.tasks.m, t.id)
	p := t.a.tasks.m[t.parent]
	share, shown := 0., false
	var outlive []outliver
	if t.a.tasks.isRow(t) {
		t.a.tasks.rowEnded(t)
		if p != nil && unit == "bytes" && t.at.n > 0 { // a pass's part, now shown as some of the pass
			share = float64(t.at.n) / float64(max(findTotal(p), t.at.n))
			shown = share >= leastShown
		}
	} else if t.at.n > 0 || t.kind != "object" || p.only() {
		share = t.a.tasks.within(t)
		shown = !t.tooSmall(share)
	}
	if shown {
		outlive = t.a.tasks.outlivers(t)
	}
	t.a.tasks.mu.Unlock()
	if m := t.chunks.Load(); shown && (m == nil || m.windows == nil) {
		t.remember(p, share, outlive)
	}
	if p != nil {
		p.mu.Lock()
		if !t.small {
			p.finished++
		}
		if unit == "bytes" && t.kind == "object" { // an analysis ended is an attempt, its object not done
			p.finishedBytes += total
		}
		p.mu.Unlock()
	}
	if t.a.reported(unit, total) {
		t.a.observe(TaskEnded{Status: t.status(time.Now())})
	}
}

func (t *Task) bringUpToDate() {
	t.mu.Lock()
	refresh := t.refresh
	t.mu.Unlock()
	if refresh != nil {
		refresh()
	}
}

func (t *Task) status(now time.Time) TaskStatus {
	t.bringUpToDate()
	t.mu.Lock()
	s := TaskStatus{ID: t.id, Parent: t.parent, Kind: t.kind, Name: t.name, Unit: t.unit, Done: t.done, Total: t.total,
		Started: t.start, Elapsed: now.Sub(t.start), Expected: t.expected, Children: t.children, Finished: t.finished, BlobsDone: t.blobsDone, Blobs: t.blobs, stages: t.stages, small: t.small, behind: t.behind,
		gateWaits: t.gateWaits, gateHolds: t.gateHolds, checked: t.checked, toCheck: t.toCheck, gateFor: now.Sub(t.gateAt), Packed: t.packed.Load().sum()}
	s.Rate, s.RateOver = t.rate.rate(now, t.done-t.from)
	if !t.elsewhereAt.IsZero() {
		s.elsewhere = now.Sub(t.elsewhereAt)
	}
	eta, from := t.eta, t.from
	t.mu.Unlock()
	if eta != nil {
		if left, ok := eta(); ok {
			s.ETA = left
			return s
		}
	}
	switch {
	case s.Total > 0 && s.Done > from && s.Done < s.Total:
		s.ETA = time.Duration(float64(s.Elapsed) * float64(s.Total-s.Done) / float64(s.Done-from))
	case s.Expected > s.Elapsed:
		s.ETA = s.Expected - s.Elapsed
	}
	return s
}

// moved is how many tasks have started, and a sum that changes as those in flight get on.
func (ts *tasks) moved() (started, done int64) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for _, t := range ts.m {
		t.mu.Lock()
		done += t.done + 1
		t.mu.Unlock()
	}
	return int64(ts.next), done
}

const maxEnded = 64

// rowEnded keeps how far t, a row, had got when it ended. ts.mu is held.
func (ts *tasks) rowEnded(t *Task) {
	t.mu.Lock()
	s := TaskStatus{ID: t.id, Parent: t.parent, Kind: t.kind, Name: t.name, Unit: t.unit, Done: t.done, Total: t.total, Started: t.start, Elapsed: time.Since(t.start), Packed: t.packed.Load().sum()}
	t.mu.Unlock()
	if s.Total <= 0 {
		return
	}
	if s.Parent != 0 && s.Done > 0 && s.Done >= heldAt(s.Total) { // a pass's part gets no further
		s.Done = s.Total
	}
	if len(ts.ended) == maxEnded {
		// The oldest, but parts have half at most: a pass has thousands, and would leave no top task's
		// end to be seen.
		i, first, parts := 0, -1, 0
		for k, e := range ts.ended {
			if e.Parent != 0 {
				if parts++; first < 0 {
					first = k
				}
			}
		}
		if parts > maxEnded/2 {
			i = first
		}
		ts.ended = slices.Delete(ts.ended, i, i+1)
	}
	ts.ended = append(ts.ended, s)
}

// Ended are the last tasks to have ended of those Status lists, as Ops or Parts, oldest first: how
// far each had got, of a known Total. One short of its Total failed, was stopped, or found it had no more to do.
func (a *Archive) Ended() []TaskStatus {
	a.tasks.mu.Lock()
	defer a.tasks.mu.Unlock()
	return slices.Clone(a.tasks.ended)
}

// Tasks reports every task in flight, parents before their children, for a status page to
// draw as a tree. Safe to call at any time, from any goroutine.
func (a *Archive) Tasks() []TaskStatus {
	a.tasks.mu.Lock()
	ts := make([]*Task, 0, len(a.tasks.m))
	for _, t := range a.tasks.m {
		ts = append(ts, t)
	}
	a.tasks.mu.Unlock()
	now := time.Now()
	out := make([]TaskStatus, len(ts))
	for i, t := range ts {
		out[i] = t.status(now)
	}
	slices.SortFunc(out, func(x, y TaskStatus) int { return cmp.Compare(x.ID, y.ID) }) // a parent starts first
	return out
}

// workDone estimates how far the work under each of tops has got, 0 to 1. An object's work
// is its subtasks', weighed by their bytes, those ended included, against its own size (or
// theirs, if more: a decoder's output): members not found yet count nothing. Its own Done is
// how far it has been read, a measure for a top object alone and only until work under it
// starts: an analyzer may read it at once (decrypting) or hardly at all (a zip by its
// directory), and a member read through before its analysis starts has done none. An analyzer that reports
// how far it has read scales what its subtasks found by that: a container read halfway is at
// most halfway. One that reports work behind its reads (ReportBehind: rankflate) counts that
// work beside its children's, those streamed out by what is written so far: their size is
// known only at the end, and their work waits for it. Its children weigh its own size at
// most, so a stream's plain text, several times its size, does not hold its bar back.
// What costs more than its size (ReportCost) weighs that in each container it is in.
func (a *Archive) workDone(tops []*Task) map[*Task]float64 {
	type node struct {
		done, total, finished int64
		extra                 int64 // of its cost, past its size
		bytes, object, behind bool
		kids                  []uint64
	}
	a.tasks.mu.Lock()
	nodes := make(map[uint64]*node, len(a.tasks.m))
	for id, t := range a.tasks.m {
		if t.small {
			continue
		}
		t.mu.Lock()
		nodes[id] = &node{done: t.done, total: t.total, finished: t.finishedBytes, bytes: t.unit == "bytes", object: t.kind == "object", behind: t.behind, extra: max(t.cost-t.total, 0)}
		t.mu.Unlock()
	}
	for id, t := range a.tasks.m {
		if p := nodes[t.parent]; p != nil && t.parent != 0 && !t.small {
			p.kids = append(p.kids, id)
		}
	}
	a.tasks.mu.Unlock()
	// f is how far id's work has got, and what is under it costs past its size.
	var f func(id uint64, depth int) (float64, float64)
	f = func(id uint64, depth int) (float64, float64) {
		n := nodes[id]
		extra := float64(n.extra)
		own := -1.0
		if n.total > 0 && n.done > 0 {
			own = min(float64(n.done)/float64(n.total), 1)
		}
		known, got := float64(n.finished), float64(n.finished)
		if depth < 64 {
			for _, k := range n.kids {
				c := nodes[k]
				w := c.total
				if w == 0 && n.behind && c.object {
					w = c.done // streamed out as it works, its size known only at the end
				}
				if c.bytes && w > 0 {
					done, more := f(k, depth+1)
					known += float64(w) + more
					got += (float64(w) + more) * done
					extra += more
				}
			}
		}
		switch {
		case n.behind && own > 0 && known == 0:
			return own, extra
		case n.behind && own > 0: // its own work, then its children's, weighed as much at most
			w, mine := min(known, float64(n.total)), float64(n.total+n.extra)
			return (own*mine + got/known*w) / (mine + w), extra
		case known == 0 && n.object && depth > 0: // read through, its analysis yet to start
			return 0, extra
		case known == 0:
			return max(own, 0), extra
		case own > 0 && !n.object:
			return own * got / known, extra
		}
		return got / max(known, float64(n.total)), extra
	}
	out := make(map[*Task]float64, len(tops))
	for _, t := range tops {
		if t != nil && nodes[t.id] != nil {
			out[t], _ = f(t.id, 0)
		}
	}
	return out
}

// TaskStarted and TaskEnded are a task of WithProgressMin's size or more starting and
// ending, for observers drawing tasks as they come and go.
type TaskStarted struct{ Status TaskStatus }
type TaskEnded struct{ Status TaskStatus }

func (TaskStarted) event() {}
func (TaskEnded) event()   {}

// taskWriter counts what passes through it as its task's progress.
type taskWriter struct {
	w io.Writer
	t *Task
}

func (w *taskWriter) Write(b []byte) (int, error) {
	n, err := w.w.Write(b)
	w.t.Add(int64(n))
	return n, err
}

// taskReader counts what is read through it as its task's progress.
type taskReader struct {
	r io.Reader
	t *Task
}

func (r *taskReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	r.t.Add(int64(n))
	return n, err
}

// ReportReads is r reporting to the task ctx carries how far into its total bytes reads have
// got from the start without a gap: a pass over a large object (preflate's over a deflate
// stream) shows its progress so. Reads ahead of that point (a peek at the end) do not count.
func ReportReads(ctx context.Context, r io.ReaderAt, total int64) io.ReaderAt {
	t := TaskOf(ctx)
	if t == nil {
		return r
	}
	return &reportingReader{r: r, t: t, total: total}
}

type reportingReader struct {
	r        io.ReaderAt
	t        *Task
	total    int64
	mu       sync.Mutex
	frontier int64
}

func (r *reportingReader) ReadAt(b []byte, off int64) (int, error) {
	n, err := r.r.ReadAt(b, off)
	r.mu.Lock()
	if off <= r.frontier {
		r.frontier = max(r.frontier, off+int64(n))
	}
	f := r.frontier
	r.mu.Unlock()
	r.t.Set(min(f, r.total), r.total)
	return n, err
}
