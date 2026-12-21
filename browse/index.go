package browse

import (
	"context"
	"slices"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// maxDepth bounds how far a walk climbs containers in containers.
const maxDepth = 32

// maxCandidates bounds the paths and refs a search reads before it stops short: one whose
// words are all common would otherwise walk the whole store to find few hits.
const maxCandidates = 20000

// walker climbs from an object to the refs that hold it, through the store's member index:
// each container's members, and the objects that decode to a container, whose members its
// members are (membersOf).
type walker struct {
	st      reassemble.Store
	mi      reassemble.MemberIndex
	holders map[reassemble.Hash][]reassemble.Hash
}

func newWalker(st reassemble.Store) (*walker, error) {
	mi, ok := st.(reassemble.MemberIndex)
	if !ok {
		return nil, huma.Error501NotImplemented("this store keeps no member index")
	}
	return &walker{st: st, mi: mi, holders: map[reassemble.Hash][]reassemble.Hash{}}, nil
}

// holdersOf is c and the objects that decode to it, at any remove: each lists c's members.
func (w *walker) holdersOf(c reassemble.Hash) []reassemble.Hash {
	if hs, ok := w.holders[c]; ok {
		return hs
	}
	out, seen := []reassemble.Hash{c}, map[reassemble.Hash]bool{c: true}
	for i := 0; i < len(out); i++ {
		ps, _ := w.st.Parents(out[i])
		for _, p := range ps {
			if seen[p] {
				continue
			}
			if rs, _ := w.st.Recipes(p); len(rs) > 0 {
				if d, ok := decoded(rs); ok && d == out[i] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
	}
	w.holders[c] = out
	return out
}

// up calls fn with each trail from a ref down to x, x named where it is held, then below;
// fn returning false stops it, and up reports whether it was stopped.
func (w *walker) up(x reassemble.Hash, below []Step, depth int, open map[reassemble.Hash]bool, fn func([]Step) bool) bool {
	if depth > maxDepth || open[x] {
		return true
	}
	open[x] = true
	defer delete(open, x)
	refs, _ := w.st.RefsOf(x)
	for _, r := range refs {
		if !fn(append([]Step{{x.String(), r}}, below...)) {
			return false
		}
	}
	ms, _ := w.mi.MembershipsOf(x)
	for _, m := range ms {
		step := append([]Step{{x.String(), m.Path}}, below...)
		for _, y := range w.holdersOf(m.Container) {
			if !w.up(y, step, depth+1, open, fn) {
				return false
			}
		}
	}
	return true
}

// Step is one object on the way to a search result, as the page's trail names it.
type Step struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Hit is a path a search found: its ref's name and each container's member path, joined by
// "/" as recorded, "." and ".." included.
type Hit struct {
	Path  string `json:"path"`
	ID    string `json:"id"`
	Size  int64  `json:"size"`
	Trail []Step `json:"trail" doc:"the objects from its ref down to it"`
}

// Results is what a search found.
type Results struct {
	// Digest is the digest the query was taken as, if any: its hits are where the objects
	// with it are, or the objects alone where no ref reaches them.
	Digest string `json:"digest,omitempty"`
	Hits   []Hit  `json:"hits"`
	More   bool   `json:"more" doc:"more may match than were returned: the limit was reached, or the search stopped short"`
}

type searchInput struct {
	Q     string `query:"q" required:"true" minLength:"1" doc:"words a path must all hold, case ignored, one of them in its own name (a ref's, or a member's path in its container); or a digest, as lookup takes it, or 8 or more hex digits starting identity hashes"`
	Limit int    `query:"limit" default:"200" minimum:"1" maximum:"5000"`
}

type searchOutput struct{ Body Results }

func (s *server) search(_ context.Context, in *searchInput) (*searchOutput, error) {
	w, err := newWalker(s.a.Store())
	if err != nil {
		return nil, err
	}
	words := strings.Fields(strings.ToLower(in.Q))
	out := Results{Hits: []Hit{}}
	seen := map[string]bool{}
	// add takes trail as a hit if its path holds every word; false once out is full.
	add := func(trail []Step) bool {
		names := make([]string, len(trail))
		for i, t := range trail {
			names[i] = t.Name
		}
		path := strings.Join(names, "/")
		if seen[path] || !all(strings.ToLower(path), words) {
			return true
		}
		if len(out.Hits) == in.Limit {
			out.More = true
			return false
		}
		seen[path] = true
		id := trail[len(trail)-1].ID
		h, _ := reassemble.ParseHash(id)
		size, _ := s.a.Size(h)
		out.Hits = append(out.Hits, Hit{path, id, size, trail})
		return true
	}
	if len(words) == 1 {
		if d, hs, ok, err := s.lookup(w.mi, words[0]); err != nil {
			return nil, err
		} else if ok {
			out.Digest = d
			words = nil // where the objects are, whatever their paths
			for _, h := range hs {
				found := false
				more := w.up(h, nil, 0, map[reassemble.Hash]bool{}, func(t []Step) bool { found = true; return add(t) })
				if !more {
					break
				}
				if !found && !add([]Step{{h.String(), ""}}) {
					break
				}
			}
			return &searchOutput{out}, nil
		}
	}
	// A hit holds one of the words in its own name: each word's matches, longest word first,
	// are climbed to their refs and kept if their whole path holds every word.
	byLen := slices.Clone(words)
	slices.SortStableFunc(byLen, func(a, b string) int { return len(b) - len(a) })
	read := 0
	more := func() bool {
		if read++; read > maxCandidates {
			out.More = true
			return false
		}
		return true
	}
	for _, word := range byLen {
		going := true
		if err := w.mi.RefsMatching(word, func(name string, h reassemble.Hash) bool {
			going = more() && add([]Step{{h.String(), name}})
			return going
		}); err != nil {
			return nil, err
		}
		if !going {
			break
		}
		if err := w.mi.MembersMatching(word, func(m reassemble.Membership) bool {
			if going = more(); !going {
				return false
			}
			for _, y := range w.holdersOf(m.Container) {
				if going = w.up(y, []Step{{m.Member.String(), m.Path}}, 0, map[reassemble.Hash]bool{}, add); !going {
					return false
				}
			}
			return true
		}); err != nil {
			return nil, err
		}
		if !going {
			break
		}
	}
	return &searchOutput{out}, nil
}

// lookup is the objects w names, if it is a digest (ParseDigest) or 8 to 63 hex digits that
// start identity hashes of members or refs' objects.
func (s *server) lookup(mi reassemble.MemberIndex, w string) (string, []reassemble.Hash, bool, error) {
	if d, err := reassemble.ParseDigest(w); err == nil {
		hs, err := s.a.Lookup(d)
		return d.String(), hs, err == nil, nil
	}
	if len(w) < 8 || len(w) >= 64 || strings.Trim(w, "0123456789abcdef") != "" {
		return "", nil, false, nil
	}
	hs, err := mi.IDsWithPrefix(w, 5000)
	return "id:" + w + "…", hs, true, err
}

func all(s string, words []string) bool {
	for _, w := range words {
		if !strings.Contains(s, w) {
			return false
		}
	}
	return true
}
