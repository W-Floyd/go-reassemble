package browse

import (
	"context"
	"slices"
	"strings"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// maxDepth bounds how deep the index walks containers in containers.
const maxDepth = 32

// index is every path the refs lay out, as tree does, walked once when the server starts:
// the store's own path index is normalized for pairing releases.
type index struct {
	mu    sync.RWMutex
	nodes []node
	done  bool
	err   error
}

type node struct {
	name   string // a ref's name, or a member's path in its container
	lower  string // the whole path, from the ref, lower case
	id     reassemble.Hash
	size   int64
	parent int32 // -1 for a ref
}

func (ix *index) build(st reassemble.Store) {
	err := ix.walk(st)
	ix.mu.Lock()
	ix.done, ix.err = true, err
	ix.mu.Unlock()
}

func (ix *index) walk(st reassemble.Store) error {
	refs, err := st.Refs()
	if err != nil {
		return err
	}
	names := make([]string, 0, len(refs))
	for n := range refs {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		size, _ := sizeOf(st, refs[n])
		if err := ix.visit(st, refs[n], n, size, -1, map[reassemble.Hash]bool{}); err != nil {
			return err
		}
	}
	return nil
}

// visit indexes h, named name under parent, and what it holds; open holds its ancestors, a
// container met again inside itself not walked twice.
func (ix *index) visit(st reassemble.Store, h reassemble.Hash, name string, size int64, parent int32, open map[reassemble.Hash]bool) error {
	ix.mu.Lock()
	lower := strings.ToLower(name)
	if parent >= 0 {
		lower = ix.nodes[parent].lower + "/" + lower
	}
	i := int32(len(ix.nodes))
	ix.nodes = append(ix.nodes, node{name, lower, h, size, parent})
	depth := 0
	for p := parent; p >= 0; p = ix.nodes[p].parent {
		depth++
	}
	ix.mu.Unlock()
	if open[h] || depth >= maxDepth {
		return nil
	}
	rs, err := st.Recipes(h)
	if err != nil {
		return err
	}
	_, ms, err := membersOf(st, h, rs)
	if err != nil || len(ms) == 0 {
		return err
	}
	open[h] = true
	defer delete(open, h)
	for _, m := range ms {
		if err := ix.visit(st, m.id, m.path, m.size, i, open); err != nil {
			return err
		}
	}
	return nil
}

func sizeOf(st reassemble.Store, h reassemble.Hash) (int64, error) {
	if n, err := st.BlobSize(h); err == nil {
		return n, nil
	}
	rs, err := st.Recipes(h)
	if err != nil || len(rs) == 0 {
		return 0, err
	}
	return rs[0].Target.Size, nil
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
	Hits    []Hit  `json:"hits"`
	More    bool   `json:"more" doc:"more matched than limit"`
	Indexed int    `json:"indexed" doc:"paths indexed so far"`
	Done    bool   `json:"done" doc:"whether indexing has finished; until then, results are of what is indexed"`
	Error   string `json:"error,omitempty" doc:"why indexing stopped early"`
}

type searchInput struct {
	Q     string `query:"q" required:"true" minLength:"1" doc:"words a path must all hold, case ignored"`
	Limit int    `query:"limit" default:"200" minimum:"1" maximum:"5000"`
}

type searchOutput struct{ Body Results }

func (s *server) search(_ context.Context, in *searchInput) (*searchOutput, error) {
	words := strings.Fields(strings.ToLower(in.Q))
	ix := s.ix
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	out := Results{Hits: []Hit{}, Indexed: len(ix.nodes), Done: ix.done}
	if ix.err != nil {
		out.Error = ix.err.Error()
	}
	for i := range ix.nodes {
		n := &ix.nodes[i]
		if !all(n.lower, words) {
			continue
		}
		if len(out.Hits) == in.Limit {
			out.More = true
			break
		}
		var trail []Step
		var names []string
		for j := int32(i); j >= 0; j = ix.nodes[j].parent {
			trail = append(trail, Step{ix.nodes[j].id.String(), ix.nodes[j].name})
			names = append(names, ix.nodes[j].name)
		}
		slices.Reverse(trail)
		slices.Reverse(names)
		out.Hits = append(out.Hits, Hit{strings.Join(names, "/"), n.id.String(), n.size, trail})
	}
	return &searchOutput{out}, nil
}

func all(s string, words []string) bool {
	for _, w := range words {
		if !strings.Contains(s, w) {
			return false
		}
	}
	return true
}
