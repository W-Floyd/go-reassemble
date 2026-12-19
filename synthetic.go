package reassemble

import "sync"

// Synthetic objects are made up by decomposing (a database's pages decompressed, its rows'
// plain text, a stream's corrections), not files anything holds: they get no aliases, which
// find files by others' checksums, and for a 482 MB map database were 2 GB of hashing. The
// store notes them, and any later found as a real file, which then gets its aliases.
const (
	syntheticNote = "reassemble:synthetic"
	realNote      = "reassemble:real"
)

// synthetics caches the store's synthetic objects not since found real.
type synthetics struct {
	mu sync.Mutex
	m  map[Hash]bool // nil until loaded
}

func (a *Archive) loadSynthetic() error {
	if a.synth.m != nil {
		return nil
	}
	syn, err := a.store.Note(syntheticNote)
	if err != nil {
		return err
	}
	real, err := a.store.Note(realNote)
	if err != nil {
		return err
	}
	m := make(map[Hash]bool, len(syn))
	for _, s := range syn {
		if h, err := ParseHash(s); err == nil {
			m[h] = true
		}
	}
	for _, s := range real {
		if h, err := ParseHash(s); err == nil {
			delete(m, h)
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

// markSynthetic notes h, just stored, as synthetic.
// isSynthetic says whether h was made up by decomposing.
func (a *Archive) isSynthetic(h Hash) (bool, error) {
	a.synth.mu.Lock()
	defer a.synth.mu.Unlock()
	if err := a.loadSynthetic(); err != nil {
		return false, err
	}
	return a.synth.m[h], nil
}

func (a *Archive) markSynthetic(h Hash) error {
	a.synth.mu.Lock()
	defer a.synth.mu.Unlock()
	if err := a.store.AddNote(syntheticNote, []string{h.String()}); err != nil {
		return err
	}
	if a.synth.m != nil {
		a.synth.m[h] = true
	}
	return nil
}

// foundReal notes h, already stored, as found as a real file, and reports whether it was
// synthetic: whether its aliases are still to be made.
func (a *Archive) foundReal(h Hash) (bool, error) {
	a.synth.mu.Lock()
	defer a.synth.mu.Unlock()
	if err := a.loadSynthetic(); err != nil {
		return false, err
	}
	if !a.synth.m[h] {
		return false, nil
	}
	if err := a.store.AddNote(realNote, []string{h.String()}); err != nil {
		return false, err
	}
	delete(a.synth.m, h)
	return true, nil
}
