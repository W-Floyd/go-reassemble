package reassemble

import "time"

// Status is what an archive is doing now (Archive.Status).
type Status struct {
	Ops []OpStatus // top tasks in flight (Tasks has them all), oldest first
	// SlotsUsed of Slots are taken by children ingested on goroutines of their own.
	SlotsUsed, Slots int
	// DeltaHeld of DeltaBudget bytes are held by delta searches.
	DeltaHeld, DeltaBudget int64
	// AliasPinned of AliasPin bytes of scratch copies are kept for the alias workers.
	AliasPinned, AliasPin int64
	PeakRSS               int64
	RSS                   int64
	Native                Native
}

// OpStatus is one long pass in flight: an ingest or verify of a large object, a pack, a
// rescan.
type OpStatus struct {
	ID          uint64 // unique in the archive's life
	Op, Object  string
	Done, Total int64 // bytes
	Started     time.Time
}

// Status reports what the archive is doing now. Safe to call at any time, from any
// goroutine.
func (a *Archive) Status() Status {
	s := Status{
		SlotsUsed: len(a.slots), Slots: cap(a.slots),
		DeltaHeld: a.deltaHeld.Load(), DeltaBudget: a.deltaBudget,
		AliasPinned: a.aliasPinned.Load(), AliasPin: a.aliasPin.Load(),
		PeakRSS: peakRSS(), RSS: currentRSS(), Native: nativeMemory(),
	}
	for _, t := range a.Tasks() {
		if t.Parent == 0 {
			s.Ops = append(s.Ops, OpStatus{ID: t.ID, Op: t.Kind, Object: t.Name, Done: t.Done, Total: t.Total, Started: t.Started})
		}
	}
	return s
}
