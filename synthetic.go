package reassemble

import (
	"context"
	"slices"
	"sync"
)

// Synthetic objects are made up by decomposing (a database's pages decompressed, its rows'
// plain text, a stream's corrections), not files anything holds: they get no aliases, which
// find files by others' checksums, and for a 482 MB map database were 2 GB of hashing. The
// store notes them, and any later found as a real file, which then gets its aliases.
const (
	SyntheticNote = "reassemble:synthetic"
	RealNote      = "reassemble:real"
)

// synthetics caches the store's synthetic objects not since found real.
type synthetics struct {
	mu   sync.Mutex    // never held over a store write: a batch with the write lock may want it
	m    map[Hash]bool // nil until loaded
	real map[Hash]bool // found real: never synthetic again
}

func (a *Archive) loadSynthetic() error {
	if a.synth.m != nil {
		return nil
	}
	syn, err := a.store.Note(SyntheticNote)
	if err != nil {
		return err
	}
	real, err := a.store.Note(RealNote)
	if err != nil {
		return err
	}
	m := make(map[Hash]bool, len(syn))
	for _, s := range syn {
		if h, err := ParseHash(s); err == nil {
			m[h] = true
		}
	}
	a.synth.real = make(map[Hash]bool, len(real))
	for _, s := range real {
		if h, err := ParseHash(s); err == nil {
			delete(m, h)
			a.synth.real[h] = true
		}
	}
	a.synth.m = m
	return nil
}

// syntheticSet returns a copy of the synthetic objects.
func (a *Archive) syntheticSet() (map[Hash]bool, error) {
	a.synth.mu.Lock()
	defer a.synth.mu.Unlock()
	if err := a.loadSynthetic(); err != nil {
		return nil, err
	}
	m := make(map[Hash]bool, len(a.synth.m))
	for h := range a.synth.m {
		m[h] = true
	}
	return m, nil
}

// isSynthetic says whether h was made up by decomposing.
func (a *Archive) isSynthetic(h Hash) (bool, error) {
	a.synth.mu.Lock()
	defer a.synth.mu.Unlock()
	if err := a.loadSynthetic(); err != nil {
		return false, err
	}
	return a.synth.m[h], nil
}

// markSynthetic notes h, just stored, as synthetic, unless it is a file too: one stored
// meanwhile, by work that did not find h stored either. If its container is not stored yet,
// storing that finds it real (realMembers); if it is another transaction's, findReal does.
func (a *Archive) markSynthetic(h Hash) error {
	// Loaded first: another batch loading it before this one commits would miss h.
	if _, err := a.isSynthetic(h); err != nil {
		return err
	}
	if err := a.store.AddNote(SyntheticNote, []string{h.String()}); err != nil {
		return err
	}
	a.synth.mu.Lock()
	if !a.synth.real[h] {
		a.synth.m[h] = true
	}
	a.synth.mu.Unlock()
	real, err := a.isFile(h)
	if err == nil && real {
		_, err = a.foundReal(h)
	}
	return err
}

// isFile reports whether a ref names h, or a container lists it as a file.
func (a *Archive) isFile(h Hash) (bool, error) {
	ls, err := a.listedAs(h)
	if err != nil || slices.ContainsFunc(ls, Listed.File) {
		return err == nil, err
	}
	names, err := a.store.RefsOf(h)
	return len(names) > 0, err
}

// madeUp is isSynthetic, but for one that is a file all the same, which it finds real.
func (a *Archive) madeUp(h Hash) (bool, error) {
	syn, err := a.isSynthetic(h)
	if err != nil || !syn {
		return false, err
	}
	real, err := a.isFile(h)
	if err != nil || !real {
		return err == nil, err
	}
	_, err = a.foundReal(h)
	return false, err
}

// realMembers finds real what r, just stored, lists as files.
func (a *Archive) realMembers(r *Recipe) error {
	if r.Meta == nil || listsMadeUp(r.Meta.Analyzer) {
		return nil
	}
	for _, e := range r.Meta.Entries {
		if in := r.Inputs[e.Input]; e.Kind == "" && in.Ref != nil {
			if _, err := a.foundReal(in.Ref.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// findReal finds real every synthetic object that is a file too: those marked by builds that
// did not look, or beside another process's ingest.
func (a *Archive) findReal(ctx context.Context) error {
	var found []Hash
	note := func(h Hash) error { found = append(found, h); return nil }
	if ki, ok := a.store.(KindIndex); ok {
		if err := ki.SyntheticFiles(ctx, SyntheticQuery{Synthetic: SyntheticNote, Real: RealNote}, note); err != nil {
			return err
		}
	} else {
		syn, err := a.syntheticSet()
		if err != nil {
			return err
		}
		for h := range syn {
			if err := ctx.Err(); err != nil {
				return err
			}
			if real, err := a.isFile(h); err != nil {
				return err
			} else if real {
				found = append(found, h)
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	a.logf("%d objects marked synthetic are files", len(found))
	return a.batch(func(a *Archive) error {
		for _, h := range found {
			if _, err := a.foundReal(h); err != nil {
				return err
			}
		}
		return nil
	})
}

// foundReal notes h, already stored, as found as a real file, and reports whether it was
// synthetic: whether its aliases are still to be made. Of calls at once, one is told so.
func (a *Archive) foundReal(h Hash) (bool, error) {
	if syn, err := a.isSynthetic(h); err != nil || !syn {
		return false, err
	}
	if err := a.store.AddNote(RealNote, []string{h.String()}); err != nil {
		return false, err
	}
	a.synth.mu.Lock()
	defer a.synth.mu.Unlock()
	was := a.synth.m[h]
	delete(a.synth.m, h)
	a.synth.real[h] = true
	return was, nil
}
