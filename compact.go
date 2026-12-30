package reassemble

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// CompactOptions chooses what Compact does beside rescan, prove and pack.
type CompactOptions struct {
	// GC is the options of a GC to end with; nil: none.
	GC *GCOptions
	// Step, if set, is called as each step not skipped is about to start, with what the ones
	// before it did: "rescan", "prove", "pack" or "gc". Its error ends the Compact.
	Step func(step string, done CompactReport) error
}

// CompactReport is what each step of a Compact did, one cut short included. A step is nil if it
// was skipped, or not reached.
type CompactReport struct {
	Rescan  *RescanReport
	Prove   *ProveReport
	Pack    *PackReport
	GC      *GCReport
	Elapsed time.Duration
}

// The steps of Compact, and in compactedNote.
const (
	stepRescan = "rescan"
	stepProve  = "prove"
	stepPack   = "pack"
	stepGC     = "gc"
)

// compactVersions are raised when a change to a step may have it find more to do in a store it
// was done with. New ops and settings are seen without (stepKey).
var compactVersions = map[string]int{stepProve: 1, stepPack: 1, stepGC: 1}

// compactedNote is the store note of the steps last finished: "STEP KEY NEWS", with the News.Tidy
// each began at, so what was stored while it ran is not counted as done.
const compactedNote = "reassemble.compacted"

// Compact does what saves space, for when time allows: Rescan, then Prove, then Pack and, only if
// asked, GC. Rescan is always offered, and itself soon ends with nothing to do. Another step is
// skipped if, since it last finished in a Compact, by any process, nothing was stored that could
// give it work, and its version, the ops and the settings it goes by are the same; and GC too if
// nothing was unreferenced, kept past its Retention or held by a pin. Skipping needs a store that
// is a NewsCounter.
//
// The report is of all that was done, also when err is not nil. The step under way is a top task
// (Tasks, Ops): kind "compact", named by the step, the steps before it done of all. The step's
// own tasks are beside it, not under.
func (a *Archive) Compact(ctx context.Context, opts CompactOptions) (rep CompactReport, err error) {
	start := time.Now()
	defer func() { rep.Elapsed = time.Since(start) }()
	total := int64(3)
	if opts.GC != nil {
		total++
	}
	run := func(i int64, step string, do func() error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if opts.Step != nil {
			if err := opts.Step(step, rep); err != nil {
				return err
			}
		}
		_, t := a.countTask(ctx, "compact", step, "steps", total)
		defer t.End()
		t.startAt(i)
		return do()
	}
	if err := run(0, stepRescan, func() error {
		r, err := a.Rescan(ctx)
		rep.Rescan = &r
		return err
	}); err != nil {
		return rep, err
	}
	// once runs step unless it is done with, and notes it done if do says to.
	once := func(i int64, step string, do func() (done bool, err error)) error {
		mark, ok, err := a.stepMark(step, opts.GC)
		if err != nil {
			return err
		}
		if ok {
			if noted, err := a.root.Note(compactedNote); err != nil || slices.Contains(noted, mark) {
				return err
			}
		}
		return run(i, step, func() error {
			if done, err := do(); err != nil || !done || !ok {
				return err
			}
			return a.replaceNote(compactedNote, mark, ofStep(step))
		})
	}
	if err := once(1, stepProve, func() (bool, error) {
		r, err := a.Prove(ctx)
		rep.Prove = &r
		return true, err
	}); err != nil {
		return rep, err
	}
	if err := once(2, stepPack, func() (bool, error) {
		r, err := a.Pack(ctx)
		rep.Pack = &r
		if r.Rechunked > 0 { // whole patches it left, which no news tells of
			if err := a.dropStep(stepGC); err != nil {
				return false, err
			}
		}
		return true, err
	}); err != nil || opts.GC == nil {
		return rep, err
	}
	untried, err := a.Untried()
	if err != nil {
		return rep, err
	}
	if err := once(3, stepGC, func() (bool, error) {
		r, err := a.GC(ctx, *opts.GC)
		rep.GC = &r
		return !opts.GC.DryRun && r.Held == 0, err
	}); err != nil {
		return rep, err
	}
	if rep.GC == nil || untried || opts.GC.DryRun {
		return rep, nil
	}
	// What it swept counts as news to Rescan: say there is still nothing to do, if so.
	if untried, err = a.Untried(); err != nil || !untried {
		return rep, err
	}
	return rep, a.settleRescan(ctx, a.analyzers(), left{lost: rep.Rescan.Unbuildable})
}

// stepMark is compactedNote's value for step begun now; ok is false if the store has no counts.
func (a *Archive) stepMark(step string, gc *GCOptions) (mark string, ok bool, err error) {
	n, ok, err := a.news() // first: what changes below after it is of what was before
	if err != nil || !ok {
		return "", false, err
	}
	keys := []string{fmt.Sprintf("v%d keep=%v", compactVersions[step], a.keepBlobs)}
	for _, op := range a.reg.Ops() {
		keys = append(keys, op.ID().String())
	}
	slices.Sort(keys)
	switch step {
	case stepPack:
		if d := a.reg.Differ(); d != nil {
			keys = append(keys, "differ="+d.Op().String())
		}
		keys = append(keys, fmt.Sprintf("%+v mem=%d probe=%d", a.packing(), a.deltaBudget, a.probeMin))
	case stepGC:
		// What a ref left goes when its time is up, and what an older analyzer gave once the
		// newer's recipe is proven: neither is news, but each lowers one of these.
		log, err := a.root.RefLog()
		if err != nil {
			return "", false, err
		}
		kept := 0
		for _, c := range log {
			if c.keeps(gc.Older) {
				kept++
			}
		}
		prov, err := a.root.Note(provisionalNote)
		if err != nil {
			return "", false, err
		}
		o := *gc
		if o.Older != nil { // its value, not where it is
			keys = append(keys, "older="+o.Older.String())
			o.Older = nil
		}
		keys = append(keys, fmt.Sprintf("%+v kept=%d provisional=%d", o, kept, len(prov)))
	}
	return fmt.Sprintf("%s %s %d", step, consultedHash(keys), n.Tidy), true, nil
}

func ofStep(step string) func(string) bool {
	return func(v string) bool { return strings.HasPrefix(v, step+" ") }
}

func (a *Archive) dropStep(step string) error {
	noted, err := a.root.Note(compactedNote)
	if err != nil {
		return err
	}
	for _, v := range noted {
		if ofStep(step)(v) {
			if err := a.root.DeleteNote(compactedNote, v); err != nil {
				return err
			}
		}
	}
	return nil
}
