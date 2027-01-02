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
	// AliasPinned of AliasPin bytes of scratch copies are kept for the alias workers, and to join
	// the parts of a file from.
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
	ETA         time.Duration `json:",omitempty"` // 0: unknown, as it is once Finishing
	// Rate is how much of Unit a second was done over the last RateOver, 90 s at most, whoever
	// asked or did not meanwhile. RateOver 0: not known yet, for the first 30 s.
	Rate     float64
	RateOver time.Duration
	// Waiting is set while all that is left of it to do waits for cores the ingests under way leave
	// idle, and has for a while: when it will be done is not known then.
	Waiting bool `json:",omitempty"`
	// Elsewhere is Waiting, but for what another op is doing, that this one needs too.
	Elsewhere bool `json:",omitempty"`
	// Step is what an op on one object is at. nil: nothing under it.
	Step *Step `json:",omitempty"`
	// Finishing is set once an object is read to its end, or as good as: Done stands still
	// there while what is left goes on.
	Finishing *Finishing `json:",omitempty"`
	// Checks is set while the recipes an object needs that are not proven yet are.
	Checks *Checks `json:",omitempty"`
	// Parts are what a pass over many objects (a pack, a rescan) has in hand, oldest first, or the
	// stage one object is at (Stages).
	Parts []OpStatus `json:",omitempty"`
	// BlobsDone and Blobs are TaskStatus's.
	BlobsDone int64 `json:",omitempty"`
	Blobs     int64 `json:",omitempty"`
	// Packed is what a pack has come to so far.
	Packed *PackTotals `json:",omitempty"`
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
// of the checks and indexes, and of the analyses that say (ReportBehind). More may follow.
type Finishing struct {
	Objects, Checks, Indexes int
	Done, Total              int64
}

// Checks are the recipes to be proven, by building them, and those of them that were.
type Checks struct{ Done, Total int }

// Status reports what the archive is doing now. Safe to call at any time, from any
// goroutine.
func (a *Archive) Status() Status {
	return Status{
		Ops:       a.Ops(),
		SlotsUsed: len(a.slots), Slots: cap(a.slots),
		DeltaHeld: a.deltaHeld.Load(), DeltaBudget: a.deltaBudget,
		AliasPinned: a.aliasPinned.Load(), AliasPin: a.aliasPin.Load(),
		PeakRSS: peakRSS(), RSS: currentRSS(), Native: nativeMemory(),
	}
}

// Ops is Status's Ops alone, without reading the process's memory for the rest.
func (a *Archive) Ops() []OpStatus { return opsOf(a.Tasks()) }

type subtasks map[uint64][]TaskStatus

func opsOf(ts []TaskStatus) []OpStatus {
	kids := subtasks{}
	for _, t := range ts {
		if t.small {
			continue
		}
		kids[t.Parent] = append(kids[t.Parent], t)
	}
	var ops []OpStatus
	for _, t := range kids[0] {
		op := kids.op(t)
		if t.Name == "" || t.stages {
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
	op := OpStatus{ID: t.ID, Op: t.Kind, Object: t.Name, Unit: t.Unit, Done: t.Done, Total: t.Total, BlobsDone: t.BlobsDone, Blobs: t.Blobs, Started: t.Started,
		Elapsed: t.Elapsed, Expected: t.Expected, ETA: t.ETA, Rate: t.Rate, RateOver: t.RateOver, Step: kids.step(t), Finishing: kids.finishing(t), Packed: t.Packed}
	if op.Finishing != nil {
		op.ETA = 0 // the reading's
	}
	if t.toCheck > 0 {
		op.Checks = &Checks{t.checked, t.toCheck}
	}
	op.Waiting = kids.waiting(t)
	op.Elsewhere = !op.Waiting && kids.elsewhere(t)
	if op.Waiting || op.Elsewhere {
		op.ETA = 0
	}
	return op
}

// waitShown is how long all of an op waits before that is said of it: it takes idle cores a chunk at
// a time.
const waitShown = 3 * time.Second

func (kids subtasks) waiting(t TaskStatus) bool {
	waits, holds, since := 0, 0, t.gateFor
	var walk func(t TaskStatus)
	walk = func(t TaskStatus) {
		waits, holds, since = waits+t.gateWaits, holds+t.gateHolds, min(since, t.gateFor)
		for _, k := range kids[t.ID] {
			walk(k)
		}
	}
	walk(t)
	return waits > 0 && holds == 0 && since >= waitShown
}

// elsewhere is whether t, or the one task under it, waits for another's work and has none of its own.
func (kids subtasks) elsewhere(t TaskStatus) bool {
	for len(kids[t.ID]) == 1 {
		t = kids[t.ID][0]
	}
	return len(kids[t.ID]) == 0 && t.gateWaits+t.gateHolds == 0 && t.elsewhere >= waitShown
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

// heldAt is the most a pass credits an object of size bytes in flight, until it ends: 99%.
func heldAt(size int64) int64 { return size/100*99 + size%100*99/100 }

func (kids subtasks) finishing(t TaskStatus) *Finishing {
	if t.Kind != "object" && t.Kind != "ingest" || t.Total <= 0 || t.Done <= 0 || t.Done < heldAt(t.Total) {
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
				if k.behind && k.Done < k.Total {
					f.Done, f.Total = f.Done+k.Done, f.Total+k.Total
				}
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
