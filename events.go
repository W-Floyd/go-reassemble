package reassemble

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Event is something an archive reports as it works, to WithObserver's function: one of
// Phase, Progress, Stored, Proven, Disproven, Aliased, Rejected, Delta, TaskStarted or TaskEnded.
type Event interface{ event() }

// Phase is a long pass starting: an ingest or verify of an object, a pack, a rescan.
type Phase struct {
	Op     string // ingest, verify, build, packing, rescanning, ...
	Object string // what it is over, if one object: a path or identity hash
	Total  int64  // bytes it will cover, if known
	Unit   string // of Total: "" bytes, or "blobs" for a pass that weighs each blob alike
	Time   time.Time
}

// Progress is how far a long pass has got, reported every 30s and at its end.
type Progress struct {
	Op, Object  string
	Done, Total int64  // bytes, or Unit
	Unit        string // "" bytes, or "blobs" for a pass that weighs each blob alike
	Objects     int64  // stored so far, for an ingest
	BlobsDone   int64  // for a pass over blobs (pack, rescan)
	Blobs       int64
	InFlight    int
	// Largest is the size of the largest blob in flight, worked on for LargestElapsed and
	// read up to LargestDone (-1: not reported).
	Largest, LargestDone int64
	LargestElapsed       time.Duration
	PeakRSS              int64
	RSS                  int64 // resident now, where the OS says (Linux): 0 where not
	Native               Native
	Elapsed              time.Duration
	ETA                  time.Duration // 0: unknown
	Basis                []slog.Attr   // what ETA was estimated from, as the estimator names it
	Time                 time.Time
}

// Stored is an object recorded: newly stored as a blob (Recipe "") or by a recipe of op
// Recipe, or found already stored (Existing).
type Stored struct {
	ID       Hash
	Size     int64
	Path     string
	Recipe   string
	Existing bool
	// Provisional: its bytes are kept beside Recipe until a full read proves it.
	Provisional bool
}

// Proven is a provisional recipe (Stored.Provisional) proven: Released are the bytes kept
// only for it, destroyed, or Trashed those the store had before, moved to trash (both 0 under
// WithKeepBlobs).
type Proven struct {
	ID       Hash
	Recipe   string
	Released int64
	Trashed  int64
}

// Freed is a blob of Size bytes moved to trash because a recipe, not a provisional one (see
// Proven) nor a delta (see Delta), now builds its object; or Destroyed (JoinOptions.Destroy).
type Freed struct {
	ID        Hash
	Size      int64
	Destroyed bool
}

// Disproven is a provisional recipe found not to build its object, and dropped: the bytes
// kept for it stay as its blob.
type Disproven struct {
	ID     Hash
	Recipe string
	Err    error
}

// Aliased is an object whose aliases an alias pass (Aliases, AliasesFrom, AliasesOf or
// Prove) recorded, sent once they are committed: read whole from what the store builds it
// from, it had its identity hash and size. One read from bytes the caller or an ingest had,
// or proven while its blob stays, is not reported, nor one whose aliases an ingest records.
type Aliased struct {
	ID    Hash
	Size  int64
	Added int   // aliases recorded
	From  int64 // where this pass's read began: past 0, an earlier one stopped there
	Time  time.Time
}

func (Proven) event()    {}
func (Freed) event()     {}
func (Disproven) event() {}
func (Aliased) event()   {}

// Rejected is an analyzer's proposal for an object turned away, and why.
type Rejected struct {
	Analyzer string
	ID       Hash
	Path     string
	Err      error
	// Retry: Err says nothing of the object (the work cut short, a read failing), so the
	// analyzer is not recorded as having tried it, and a later rescan tries it again.
	Retry bool
}

// Delta is a blob replaced by a delta against Base.
type Delta struct {
	Target, Base Hash
	Size         int64 // the delta's
	TargetSize   int64
	Path         string        // the target's in its container, as Stored.Path; "" if none
	Op           string        // the recipe's: splice@1 when diffed in chunks
	Chunks       int           // windows diffed, 0 when whole
	Via          string        // what found the base: "bands", "anchors", both ("bands and anchors"), or "" (its path, or a rechunk)
	Took         time.Duration // searching for it: building the base, diffing, rebuilding to check
}

func (Phase) event()    {}
func (Progress) event() {}
func (Stored) event()   {}
func (Rejected) event() {}
func (Delta) event()    {}

// WithObserver calls f with every Event. f is called from the goroutines doing the work, at
// once from several: it must be safe for that, and quick (hand slow work off, as Events
// does).
func WithObserver(f func(Event)) Option { return func(a *Archive) { a.observer = f } }

func (a *Archive) observe(e Event) {
	a.logEvent(e)
	if a.observer != nil {
		a.observer(e)
	}
}

// logEvent writes e's record to the logger, for the events that have one ("phase",
// "progress"): made from the event, the two cannot disagree.
func (a *Archive) logEvent(e Event) {
	switch e := e.(type) {
	case Phase:
		attrs := []slog.Attr{slog.String("cmd", e.Op)}
		if e.Object != "" {
			attrs = append(attrs, slog.String("object", e.Object))
		}
		attrs = append(attrs, slog.Int64("total", e.Total))
		a.log.LogAttrs(context.Background(), slog.LevelInfo, "phase", attrs...)
	case Progress:
		attrs := []slog.Attr{slog.String("cmd", e.Op)}
		if e.Object != "" {
			attrs = append(attrs, slog.String("object", e.Object))
		}
		attrs = append(attrs, slog.Int64("done", e.Done), slog.Int64("total", e.Total))
		if e.Blobs > 0 {
			attrs = append(attrs, slog.Int64("blobs_done", e.BlobsDone), slog.Int64("blobs", e.Blobs))
		}
		attrs = append(attrs, slog.Int64("elapsed_s", int64(e.Elapsed.Seconds())))
		if e.Total > 0 {
			attrs = append(attrs, slog.Int64("pct", e.Done*100/e.Total))
		}
		if e.Objects > 0 {
			attrs = append(attrs, slog.Int64("objects", e.Objects))
		}
		if e.InFlight > 0 {
			attrs = append(attrs, slog.Int("in_flight", e.InFlight), slog.Int64("largest", e.Largest),
				slog.Int64("largest_s", int64(e.LargestElapsed.Seconds())))
			if e.LargestDone >= 0 && e.Largest > 0 {
				attrs = append(attrs, slog.Int64("largest_pct", e.LargestDone*100/e.Largest))
			}
		}
		if e.PeakRSS > 0 {
			attrs = append(attrs, slog.Int64("peak_rss", e.PeakRSS))
		}
		if e.RSS > 0 {
			attrs = append(attrs, slog.Int64("rss", e.RSS))
		}
		if e.Native != (Native{}) {
			attrs = append(attrs, slog.Int64("native", e.Native.Live), slog.Int64("native_charged", e.Native.Charged))
		}
		if e.ETA > 0 {
			attrs = append(attrs, slog.Int64("eta_s", int64(e.ETA.Seconds())))
		}
		attrs = append(attrs, e.Basis...)
		a.log.LogAttrs(context.Background(), slog.LevelInfo, "progress", attrs...)
	}
}

// Events adapts a channel to WithObserver: an event the channel has no room for is
// dropped, never waited for, and counted by the returned function.
func Events(ch chan<- Event) (observer func(Event), dropped func() int64) {
	var mu sync.Mutex
	var n int64
	return func(e Event) {
			select {
			case ch <- e:
			default:
				mu.Lock()
				n++
				mu.Unlock()
			}
		}, func() int64 {
			mu.Lock()
			defer mu.Unlock()
			return n
		}
}
