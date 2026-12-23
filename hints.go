package reassemble

import (
	"bytes"
	"cmp"
	"context"
	"slices"
	"strings"
)

// hintSet is what containers say of objects: a hint for each kind an object is a member
// under, as the same bytes may be a file in one and a member's compressed stream in another.
type hintSet struct {
	first map[Hash]Hint
	more  map[Hash][]Hint // of the few with several kinds, the others
}

func newHintSet() *hintSet { return &hintSet{first: map[Hash]Hint{}, more: map[Hash][]Hint{}} }

// add adds hint, in the place of one of its kind.
func (s *hintSet) add(h Hash, hint Hint) {
	if f, ok := s.first[h]; !ok || f.Kind == hint.Kind {
		s.first[h] = hint
		return
	}
	for i, m := range s.more[h] {
		if m.Kind == hint.Kind {
			s.more[h][i] = hint
			return
		}
	}
	s.more[h] = append(s.more[h], hint)
}

// file adds that h is a file nothing contains: what a ref names. Only one that is a member
// too needs it said.
func (s *hintSet) file(h Hash) {
	if f, ok := s.first[h]; ok && f.Kind != "" && !slices.ContainsFunc(s.more[h], func(m Hint) bool { return m.Kind == "" }) {
		s.more[h] = append(s.more[h], Hint{})
	}
}

// all is a hint for each of h's kinds, one naming a kind before a plain file's: it says more.
// An object no container lists has Hint{}.
func (s *hintSet) all(h Hash) []Hint {
	hs := append([]Hint{s.first[h]}, s.more[h]...)
	slices.SortFunc(hs, func(x, y Hint) int { return cmp.Compare(y.Kind, x.Kind) })
	return hs
}

// name is what to call h in progress and logs.
func (s *hintSet) name(h Hash) string { return taskName(h, s.first[h]) }

// kind is the kind h is first tried under.
func (s *hintSet) kind(h Hash) string { return s.all(h)[0].Kind }

func (s *hintSet) kinds() []string {
	seen := map[string]bool{}
	for _, h := range s.first {
		seen[h.Kind] = true
	}
	for _, hs := range s.more {
		for _, h := range hs {
			seen[h.Kind] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Listed is an object listed in a container under a kind, by a recipe of Analyzer.
type Listed struct {
	Container Hash
	Path      string
	Kind      string
	Analyzer  string
}

// File reports whether l lists its member as a file, not something made up: compressed
// bytes, or a container's metadata.
func (l Listed) File() bool { return l.Kind == "" && !listsMadeUp(l.Analyzer) }

// listsMadeUp reports whether what analyzer lists without a kind is made up all the same: a
// zImage's payload, cut from it.
func listsMadeUp(analyzer string) bool { return strings.HasPrefix(analyzer, "zimage@") }

// KindIndex is a Store that indexes the kinds objects are listed under, rather than having
// each container's recipe read for them.
type KindIndex interface {
	// ListedAs returns one listing of h for each kind it is listed under by each analyzer.
	ListedAs(h Hash) ([]Listed, error)
	// SyntheticFiles calls fn for each object noted under q.Synthetic and not q.Real that a
	// ref names, or that a container lists as a file (Listed.File).
	SyntheticFiles(ctx context.Context, q SyntheticQuery, fn func(Hash) error) error
}

// SyntheticQuery is what SyntheticFiles selects by.
type SyntheticQuery struct{ Synthetic, Real string }

// listedAs is KindIndex's ListedAs, from the containers' recipes for a Store without it.
func (a *Archive) listedAs(h Hash) ([]Listed, error) {
	if ki, ok := a.store.(KindIndex); ok {
		if ls, err := ki.ListedAs(h); err != nil || len(ls) > 0 {
			return ls, err
		} // none: or its containers' listings are yet to be made
	}
	parents, err := a.store.Parents(h)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(parents, func(x, y Hash) int { return bytes.Compare(x[:], y[:]) })
	type key struct{ kind, analyzer string }
	seen := map[key]bool{}
	var out []Listed
	for _, p := range parents {
		rs, err := a.store.Recipes(p)
		if err != nil {
			return nil, err
		}
		for _, r := range rs {
			for _, e := range r.Meta.entries() {
				k := key{e.Kind, r.Meta.Analyzer}
				if in := r.Inputs[e.Input]; in.Ref != nil && in.Ref.ID == h && !seen[k] {
					seen[k] = true
					out = append(out, Listed{Container: p, Path: e.Path, Kind: e.Kind, Analyzer: r.Meta.Analyzer})
				}
			}
		}
	}
	return out, nil
}

// addHints adds h's hints to s, as Rescan gives them.
func (a *Archive) addHints(s *hintSet, h Hash) error {
	ls, err := a.listedAs(h)
	if err != nil {
		return err
	}
	for _, l := range ls {
		s.add(h, Hint{Path: l.Path, Kind: l.Kind, Group: containerGroup(l.Container)})
	}
	names, err := a.store.RefsOf(h)
	if len(names) > 0 {
		s.file(h)
	}
	return err
}
