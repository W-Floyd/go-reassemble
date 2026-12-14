package reassemble

import (
	"cmp"
	"slices"
	"sync"
	"time"
)

// Status is what an archive is doing now (Archive.Status).
type Status struct {
	Ops []OpStatus // long passes in flight, oldest first
	// SlotsUsed of Slots are taken by children ingested on goroutines of their own.
	SlotsUsed, Slots int
	// DeltaHeld of DeltaBudget bytes are held by delta searches.
	DeltaHeld, DeltaBudget int64
	// AliasPinned of AliasPin bytes of scratch copies are kept for the alias workers.
	AliasPinned, AliasPin int64
	PeakRSS               int64
}

// OpStatus is one long pass in flight: an ingest or verify of a large object, a pack, a
// rescan.
type OpStatus struct {
	ID          uint64 // unique in the archive's life
	Op, Object  string
	Done, Total int64 // bytes
	Started     time.Time
}

// ops are the long passes in flight, for Status.
type ops struct {
	mu   sync.Mutex
	next uint64
	m    map[uint64]*opEntry
}

type opEntry struct {
	op, object string
	total      int64
	started    time.Time
	done       func() int64
}

func (o *ops) add(e *opEntry) uint64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = map[uint64]*opEntry{}
	}
	o.next++
	o.m[o.next] = e
	return o.next
}

func (o *ops) remove(id uint64) {
	o.mu.Lock()
	delete(o.m, id)
	o.mu.Unlock()
}

// Status reports what the archive is doing now. Safe to call at any time, from any
// goroutine.
func (a *Archive) Status() Status {
	s := Status{
		SlotsUsed: len(a.slots), Slots: cap(a.slots),
		DeltaHeld: a.deltaHeld.Load(), DeltaBudget: a.deltaBudget,
		AliasPinned: a.aliasPinned.Load(), AliasPin: a.aliasPin,
		PeakRSS: peakRSS(),
	}
	a.ops.mu.Lock()
	for id, e := range a.ops.m {
		s.Ops = append(s.Ops, OpStatus{ID: id, Op: e.op, Object: e.object, Total: e.total, Started: e.started})
	}
	a.ops.mu.Unlock()
	for i := range s.Ops { // outside ops.mu: done takes its pass's own lock
		a.ops.mu.Lock()
		e := a.ops.m[s.Ops[i].ID]
		a.ops.mu.Unlock()
		if e != nil {
			s.Ops[i].Done = e.done()
		}
	}
	slices.SortFunc(s.Ops, func(x, y OpStatus) int { return cmp.Compare(x.ID, y.ID) })
	return s
}
