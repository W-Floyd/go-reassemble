package reassemble

import (
	"cmp"
	"time"
)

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
	Unit        string `json:",omitempty"` // what Done and Total count
	Done, Total int64  // Total 0: unknown
	Started     time.Time
	Elapsed     time.Duration `json:",omitempty"`
	Expected    time.Duration `json:",omitempty"` // how long it should take in all; 0: unknown
	ETA         time.Duration `json:",omitempty"` // 0: unknown
	// Step is what an op on one object is at. nil: nothing under it.
	Step *Step `json:",omitempty"`
	// Finishing is set once an object is read to its end, or as good as: Done stands still
	// there while what is left goes on.
	Finishing *Finishing `json:",omitempty"`
	// Parts are what a pass over many objects (a pack, a rescan) has in hand, oldest first.
	Parts []OpStatus `json:",omitempty"`
}

// Step is a subtask in hand: of the newest under each other, the deepest part way through a
// known total, or else that has got anywhere, or else at all.
type Step struct {
	Kind, Name, Unit  string
	Done, Total       int64
	Expected, Elapsed time.Duration
}

// Finishing is what is in hand of an object read to its end: Objects in it, Checks of
// recipes, by building them, and Indexes being made of streams. Done of Total are the bytes
// of the checks and indexes. More may follow.
type Finishing struct {
	Objects, Checks, Indexes int
	Done, Total              int64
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
	s.Ops = opsOf(a.Tasks())
	return s
}

type subtasks map[uint64][]TaskStatus

func opsOf(ts []TaskStatus) []OpStatus {
	kids := subtasks{}
	for _, t := range ts {
		kids[t.Parent] = append(kids[t.Parent], t)
	}
	var ops []OpStatus
	for _, t := range kids[0] {
		op := kids.op(t)
		if t.Name == "" {
			op.Step = nil // only one of its parts'
			for _, k := range kids[t.ID] {
				op.Parts = append(op.Parts, kids.op(k))
			}
		}
		ops = append(ops, op)
	}
	return ops
}

func (kids subtasks) op(t TaskStatus) OpStatus {
	return OpStatus{ID: t.ID, Op: t.Kind, Object: t.Name, Unit: t.Unit, Done: t.Done, Total: t.Total, Started: t.Started,
		Elapsed: t.Elapsed, Expected: t.Expected, ETA: t.ETA, Step: kids.step(t), Finishing: kids.finishing(t)}
}

func (kids subtasks) step(t TaskStatus) *Step {
	var deepest, moving, measured *TaskStatus
	for under := kids[t.ID]; len(under) > 0; under = kids[deepest.ID] {
		deepest = &under[len(under)-1] // in order of ID: the newest
		if deepest.Done > 0 {
			moving = deepest
			if deepest.Done < deepest.Total {
				measured = deepest
			}
		}
	}
	at := cmp.Or(measured, moving, deepest)
	if at == nil {
		return nil
	}
	return &Step{Kind: at.Kind, Name: at.Name, Unit: at.Unit, Done: at.Done, Total: at.Total, Expected: at.Expected, Elapsed: at.Elapsed}
}

func (kids subtasks) finishing(t TaskStatus) *Finishing {
	// A pass holds what it credits an object at 99% until it ends.
	if t.Kind != "object" && t.Kind != "ingest" || t.Total <= 0 || t.Done < t.Total/100*99 {
		return nil
	}
	f := &Finishing{}
	var walk func(id uint64) (found bool)
	walk = func(id uint64) (found bool) {
		for _, k := range kids[id] {
			switch k.Kind {
			case "check":
				f.Checks++
			case "index":
				f.Indexes++
			case "object":
				if !walk(k.ID) {
					f.Objects++
				}
				found = true
				continue
			default:
				found = walk(k.ID) || found
				continue
			}
			found = true
			f.Done, f.Total = f.Done+min(k.Done, k.Total), f.Total+k.Total
		}
		return found
	}
	if !walk(t.ID) && len(kids[t.ID]) == 0 {
		return nil // nothing under it yet: read to be named, say, and still to be decomposed
	}
	return f
}
