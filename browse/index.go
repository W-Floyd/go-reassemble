package browse

import (
	"context"
	"fmt"
	"maps"
	"math"
	"path"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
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
// members are (membersOf), and what it is a view of.
type walker struct {
	reg     *reassemble.Registry
	st      reassemble.Store
	mi      reassemble.MemberIndex
	holders map[reassemble.Hash][]reassemble.Hash
	joins   map[reassemble.Hash]map[string]bool // togetherOf
}

func newWalker(reg *reassemble.Registry, st reassemble.Store) (*walker, error) {
	mi, ok := st.(reassemble.MemberIndex)
	if !ok {
		return nil, huma.Error501NotImplemented("this store keeps no member index")
	}
	return &walker{reg: reg, st: st, mi: mi, holders: map[reassemble.Hash][]reassemble.Hash{}, joins: map[reassemble.Hash]map[string]bool{}}, nil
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
				if d, ok := decoded(w.reg, rs); ok && d == out[i] {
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
	vs, _ := w.st.ViewsOf(x)
	for _, v := range vs {
		step, fn := append([]Step{{x.String(), v.Name}}, below...), fn
		if v.By == "join@1" {
			// A view of its first part, which releases without the others may hold too.
			at, all := w.togetherOf(x), fn
			fn = func(t []Step) bool {
				if at[inFolder(t[0].Name)] || slices.ContainsFunc(t[:len(t)-len(step)], func(s Step) bool { return at[s.ID] }) {
					return all(t)
				}
				return true
			}
		}
		for _, y := range w.holdersOf(v.Of) {
			if !w.up(y, step, depth+1, open, fn) {
				return false
			}
		}
	}
	return true
}

// togetherOf is where all the parts j was joined from are: the IDs of containers, and the folders
// of refs (inFolder).
func (w *walker) togetherOf(j reassemble.Hash) map[string]bool {
	if at, ok := w.joins[j]; ok {
		return at
	}
	parts, _ := (&mapper{st: w.st}).partsOf(j)
	var at map[string]bool
	for i, p := range parts {
		has := map[string]bool{}
		w.placesOf(p, has, map[reassemble.Hash]bool{})
		if i == 0 {
			at = has
		}
		maps.DeleteFunc(at, func(k string, _ bool) bool { return !has[k] })
		if len(at) == 0 {
			break
		}
	}
	w.joins[j] = at
	return at
}

// placesOf adds to at where x is, as togetherOf says it. What holds x alone, as a sparse image
// does its span, is in its place.
func (w *walker) placesOf(x reassemble.Hash, at map[string]bool, seen map[reassemble.Hash]bool) {
	if seen[x] {
		return
	}
	seen[x] = true
	refs, _ := w.st.RefsOf(x)
	for _, r := range refs {
		at[inFolder(r)] = true
	}
	ms, _ := w.mi.MembershipsOf(x)
	for _, m := range ms {
		rs, _ := w.st.Recipes(m.Container)
		alone := len(reassemble.FirstMembers(rs)) == 1
		for _, y := range w.holdersOf(m.Container) {
			if alone {
				w.placesOf(y, at, seen)
			} else {
				at[y.String()] = true
			}
		}
	}
}

// inFolder is the folder of the ref name, told from an ID by its slash.
func inFolder(name string) string { return path.Dir(name) + "/" }

// Step is one object on the way to a search result, as the page's trail names it. An empty
// file has no ID.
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
	Q        string `query:"q" required:"true" minLength:"1" doc:"words a path must all hold, case ignored, one of them in its own name (a ref's, or a member's path in its container); size:>10M, size:<=4k, size:1M..2G or size:123 (K, M, G, T: powers of 1024) on its size; ext:png on its name's extension; in:PREFIX on its ref's name; re:PATTERN (RE2; (?i) to ignore case; \\s for a space) on its own name; a leading - excludes what a word or term matches. Or a digest, as lookup takes it, or 8 or more hex digits starting identity hashes."`
	Limit    int    `query:"limit" default:"200" minimum:"1" maximum:"5000"`
	Offset   int    `query:"offset" minimum:"0" maximum:"1000000" doc:"hits to skip: the search runs again, in the same order, for the next page"`
	Distinct bool   `query:"distinct" default:"true" doc:"one hit an object, at the first path found that passes; false: a hit a path"`
}

type searchOutput struct{ Body Results }

// query is a search: words a hit's path must all hold, one in its own name, and filters on the
// hit itself.
type query struct {
	words    []string         // lower case
	ext      string           // lower case, no dot; "" for any
	in       string           // its ref's name starts with this
	min, max int64            // its size; max < 0 for no bound
	res      []*regexp.Regexp // its own name matches each
	not      exclude          // what a hit must not be: each term the query negates
}

// exclude is a query's negated terms: a hit matching any is left out.
type exclude struct {
	words, exts, ins []string
	sizes            [][2]int64 // ranges as min and max, max < 0 for no bound
	res              []*regexp.Regexp
}

func (q query) filtered() bool {
	n := q.not
	return q.ext != "" || q.in != "" || q.min > 0 || q.max >= 0 || len(q.res) > 0 || len(n.words)+len(n.exts)+len(n.ins)+len(n.sizes)+len(n.res) > 0
}

// owns reports whether a hit whose own name is name, of size, can pass: the filters that
// judge the hit alone, before any walk to its refs.
func (q query) owns(name string, size int64) bool {
	own := strings.ToLower(name)
	if q.ext != "" && !strings.HasSuffix(own, "."+q.ext) || size < q.min || q.max >= 0 && size > q.max {
		return false
	}
	for _, re := range q.res {
		if !re.MatchString(name) {
			return false
		}
	}
	for _, w := range q.not.words {
		if strings.Contains(own, w) {
			return false
		}
	}
	return !q.not.excludes("", own, name, "\x00", size)
}

// excludes reports whether a hit at path, its own name own (name as it is) and of size,
// matches a negated term; path and own are lower case, ref is its ref's name as it is.
func (n exclude) excludes(path, own, name, ref string, size int64) bool {
	for _, re := range n.res {
		if re.MatchString(name) {
			return true
		}
	}
	for _, w := range n.words {
		if strings.Contains(path, w) {
			return true
		}
	}
	for _, e := range n.exts {
		if strings.HasSuffix(own, "."+e) {
			return true
		}
	}
	for _, p := range n.ins {
		if strings.HasPrefix(ref, p) {
			return true
		}
	}
	for _, r := range n.sizes {
		if size >= r[0] && (r[1] < 0 || size <= r[1]) {
			return true
		}
	}
	return false
}

// parseQuery reads words and size:, ext: and in: terms, each negated by a leading "-".
func parseQuery(s string) (query, error) {
	q := query{max: -1}
	for _, f := range strings.Fields(s) {
		neg := len(f) > 1 && f[0] == '-'
		if neg {
			f = f[1:]
		}
		k, v, ok := strings.Cut(f, ":")
		switch k = strings.ToLower(k); {
		case ok && k == "size":
			lo, hi, err := sizeRange(v)
			if err != nil {
				return q, huma.Error422UnprocessableEntity(fmt.Sprintf("size:%s: %v", v, err))
			}
			if neg {
				q.not.sizes = append(q.not.sizes, [2]int64{lo, hi})
			} else {
				q.min, q.max = lo, hi
			}
		case ok && k == "ext":
			e := strings.ToLower(strings.TrimPrefix(v, "."))
			if neg {
				q.not.exts = append(q.not.exts, e)
			} else {
				q.ext = e
			}
		case ok && k == "re":
			re, err := regexp.Compile(v)
			if err != nil {
				return q, huma.Error422UnprocessableEntity(fmt.Sprintf("re:%s: %v", v, err))
			}
			if neg {
				q.not.res = append(q.not.res, re)
			} else {
				q.res = append(q.res, re)
			}
		case ok && k == "in":
			if neg {
				q.not.ins = append(q.not.ins, v)
			} else {
				q.in = v
			}
		case neg:
			q.not.words = append(q.not.words, strings.ToLower(f))
		default:
			q.words = append(q.words, strings.ToLower(f))
		}
	}
	return q, nil
}

// required is the longest text every match of re holds, case aside: "" if none.
func required(re *regexp.Regexp) string {
	r, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return ""
	}
	var lit func(r *syntax.Regexp) string
	lit = func(r *syntax.Regexp) string {
		switch r.Op {
		case syntax.OpLiteral:
			return string(r.Rune)
		case syntax.OpCapture, syntax.OpPlus:
			return lit(r.Sub[0])
		case syntax.OpRepeat:
			if r.Min > 0 {
				return lit(r.Sub[0])
			}
		case syntax.OpConcat:
			// Runs of literals side by side join; the longest run or child is the answer.
			best, run := "", ""
			for _, c := range r.Sub {
				if c.Op == syntax.OpLiteral {
					run += string(c.Rune)
					continue
				}
				best, run = longer(best, run), ""
				best = longer(best, lit(c))
			}
			return longer(best, run)
		}
		return ""
	}
	return strings.ToLower(lit(r.Simplify())) // the index ignores case
}

func longer(a, b string) string {
	if len(b) > len(a) {
		return b
	}
	return a
}

// sizeRange reads >N, >=N, <N, <=N, N..M or N, N a number with an optional K, M, G or T
// (powers of 1024), B or iB after it ignored.
func sizeRange(v string) (lo, hi int64, err error) {
	if a, b, ok := strings.Cut(v, ".."); ok {
		if lo, err = bytesOf(a); err == nil {
			hi, err = bytesOf(b)
		}
		return lo, hi, err
	}
	for _, op := range []string{">=", "<=", ">", "<"} {
		if rest, ok := strings.CutPrefix(v, op); ok {
			n, err := bytesOf(rest)
			switch op {
			case ">=":
				return n, -1, err
			case ">":
				return n + 1, -1, err
			case "<=":
				return 0, n, err
			default:
				return 0, max(n-1, 0), err
			}
		}
	}
	n, err := bytesOf(v)
	return n, n, err
}

func bytesOf(s string) (int64, error) {
	s = strings.TrimSuffix(strings.TrimSuffix(strings.ToUpper(s), "B"), "I")
	mult := float64(1)
	if n := len(s); n > 0 {
		if i := strings.IndexByte("KMGT", s[n-1]); i >= 0 {
			mult, s = math.Pow(1024, float64(i+1)), s[:n-1]
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 {
		return 0, fmt.Errorf("not a size")
	}
	return int64(f * mult), nil
}

func (s *server) search(_ context.Context, in *searchInput) (*searchOutput, error) {
	w, err := newWalker(s.a.Registry(), s.a.Store())
	if err != nil {
		return nil, err
	}
	q, err := parseQuery(in.Q)
	if err != nil {
		return nil, err
	}
	words := q.words
	out := Results{Hits: []Hit{}}
	seen := map[string]bool{} // hits taken or skipped: by object if distinct, else by path
	skipped, full := 0, false
	// add takes trail as a hit if its path holds every word and it passes the filters, and
	// reports whether it did; full is set once out holds the limit.
	add := func(trail []Step) bool {
		names := make([]string, len(trail))
		for i, t := range trail {
			names[i] = t.Name
		}
		path := strings.Join(names, "/")
		own := strings.ToLower(names[len(names)-1])
		id := trail[len(trail)-1].ID
		key := path
		if in.Distinct && id != "" { // an empty file is its path alone
			key = id
		}
		if full || seen[key] || !all(strings.ToLower(path), words) || q.ext != "" && !strings.HasSuffix(own, "."+q.ext) || !strings.HasPrefix(names[0], q.in) {
			return true
		}
		for _, re := range q.res {
			if !re.MatchString(names[len(names)-1]) {
				return false
			}
		}
		h, _ := reassemble.ParseHash(id)
		size, _ := s.a.Size(h)
		if size < q.min || q.max >= 0 && size > q.max || q.not.excludes(strings.ToLower(path), own, names[len(names)-1], names[0], size) {
			return false
		}
		if len(out.Hits) == in.Limit {
			out.More, full = true, true
			return false
		}
		seen[key] = true
		if skipped < in.Offset {
			skipped++
			return true
		}
		out.Hits = append(out.Hits, Hit{path, id, size, trail})
		return true
	}
	// take is add for a walk: it stops at the limit, or at the object's first hit if distinct.
	take := func(trail []Step) bool {
		took := add(trail)
		return !full && !(took && in.Distinct)
	}
	if len(words) == 1 && !q.filtered() {
		if d, hs, ok, err := s.lookup(w.mi, words[0]); err != nil {
			return nil, err
		} else if ok {
			out.Digest = d
			words = nil // where the objects are, whatever their paths
			for _, h := range hs {
				found := false
				w.up(h, nil, 0, map[reassemble.Hash]bool{}, func(t []Step) bool { found = true; return take(t) })
				if !found {
					add([]Step{{h.String(), ""}})
				}
				if full {
					break
				}
			}
			return &searchOutput{out}, nil
		}
	}
	// A hit holds one of the words in its own name: each word's matches, longest word first,
	// are climbed to their refs and kept if they pass. With no words, members of the extension
	// or, failing that, of the size, largest first.
	subs := slices.Clone(words)
	slices.SortStableFunc(subs, func(a, b string) int { return len(b) - len(a) })
	refsToo := true
	switch {
	case len(subs) > 0:
	case q.ext != "":
		subs, refsToo = []string{"." + q.ext}, false
	case len(q.res) > 0:
		// What the patterns require literally narrows the candidates; with nothing, a scan.
		lit := ""
		for _, re := range q.res {
			if l := required(re); len(l) > len(lit) {
				lit = l
			}
		}
		subs = []string{lit}
	case q.min > 0 || q.max >= 0:
		subs, refsToo = []string{""}, false
	default:
		return nil, huma.Error422UnprocessableEntity("search for a word, ext:, size: or re:")
	}
	read := 0
	more := func() bool {
		if read++; read > maxCandidates*(1+in.Offset/in.Limit) {
			out.More = true
			return false
		}
		return true
	}
	// Candidates are gathered, then looked up: searches that each held a read open while they
	// wanted another could all wait for one.
	for _, sub := range subs {
		going := true
		if refsToo {
			var refs [][]Step
			if err := w.mi.RefsMatching(sub, func(name string, h reassemble.Hash) bool {
				if going = more(); going {
					refs = append(refs, []Step{{h.String(), name}})
				}
				return going
			}); err != nil {
				return nil, err
			}
			for _, r := range refs {
				if add(r); full {
					break
				}
			}
			if !going || full {
				break
			}
		}
		var members []reassemble.Membership
		if err := w.mi.MembersMatching(reassemble.MemberQuery{Sub: sub, MinSize: q.min, MaxSize: q.max}, func(m reassemble.Membership) bool {
			if going = more(); !going {
				return false
			}
			if q.owns(m.Path, m.Size) { // else no path from a ref would pass
				members = append(members, m)
			}
			return true
		}); err != nil {
			return nil, err
		}
		for _, m := range members {
			// An object taken already, distinct, is not walked again.
			id := idOf(m.Member)
			if in.Distinct && seen[id] {
				continue
			}
			for _, y := range w.holdersOf(m.Container) {
				if in.Distinct && seen[id] {
					break
				}
				w.up(y, []Step{{id, m.Path}}, 0, map[reassemble.Hash]bool{}, take)
				if full {
					break
				}
			}
			if full {
				break
			}
		}
		if !going || full {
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
