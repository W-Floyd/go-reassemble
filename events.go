package reassemble

import (
	"sync"
	"time"
)

// Event is something an archive reports as it works, to WithObserver's function: one of
// Phase, Progress, Stored, Rejected or Delta.
type Event interface{ event() }

// Phase is a long pass starting: an ingest or verify of an object, a pack, a rescan.
type Phase struct {
	Op     string // ingest, verify, build, packing, rescanning, ...
	Object string // what it is over, if one object: a path or identity hash
	Total  int64  // bytes it will cover, if known
	Time   time.Time
}

// Progress is how far a long pass has got, reported every 30s and at its end.
type Progress struct {
	Op, Object  string
	Done, Total int64 // bytes
	Objects     int64 // stored so far, for an ingest
	BlobsDone   int64 // for a pass over blobs (pack, rescan)
	Blobs       int64
	InFlight    int
	PeakRSS     int64
	Elapsed     time.Duration
	ETA         time.Duration // 0: unknown
	Time        time.Time
}

// Stored is an object recorded: newly stored as a blob (Recipe "") or by a recipe of op
// Recipe, or found already stored (Existing).
type Stored struct {
	ID       Hash
	Size     int64
	Path     string
	Recipe   string
	Existing bool
}

// Rejected is an analyzer's proposal for an object turned away, and why.
type Rejected struct {
	Analyzer string
	ID       Hash
	Path     string
	Err      error
}

// Delta is a blob replaced by a delta against Base.
type Delta struct {
	Target, Base Hash
	Size         int64 // the delta's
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
	if a.observer != nil {
		a.observer(e)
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
