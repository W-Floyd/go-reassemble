package browse

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/danielgtaylor/huma/v2"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// MapNode is a file or folder of a map, or several files too small to be shown apart.
type MapNode struct {
	Name  string `json:"name"`
	Size  int64  `json:"size" doc:"of all the files in it, unpacked, each as often as it is there"`
	Files int64  `json:"files,omitempty" doc:"how many those are, if not one"`
	ID    string `json:"id,omitempty" doc:"the object it is; empty for a folder"`
	// Packed is a container's own size.
	Packed int64      `json:"packed,omitempty" doc:"a container's own size"`
	Stored string     `json:"stored,omitempty" enum:"bytes,difference,built" doc:"how a file is stored; empty for a container"`
	Places int        `json:"places,omitempty" doc:"how many places in the store hold the object, if more than one"`
	Small  bool       `json:"small,omitempty" doc:"several files, each too small to be shown"`
	Kids   []*MapNode `json:"kids,omitempty" doc:"what it holds, largest first"`

	as [][2]reassemble.Hash // the objects it is in its container, and the files those decode to
}

// Map is a map, or how far making it has got.
type Map struct {
	Root *MapNode `json:"root,omitempty" doc:"absent while it is being made: ask again"`
	// Read and Left count containers.
	Read int64 `json:"read" doc:"containers read so far"`
	Left int64 `json:"left" doc:"those found and still to be read"`
}

type mapInput struct {
	Prefix string `query:"prefix" doc:"the folder of refs to map; empty for all"`
	ID     string `query:"id" doc:"the object to map, instead of refs"`
	Dir    string `query:"dir" doc:"the folder in that object"`
	Parts  int64  `query:"parts" default:"50000" minimum:"1" maximum:"400000" doc:"files under one such part of the whole are shown together"`
}

type mapOutput struct{ Body Map }

const (
	// mapWait is how long a request waits for a map before it says how far it is.
	mapWait = time.Second
	// mapLeft is how long after it was last asked for a map is given up.
	mapLeft = 5 * time.Second
	// mapKept is how long what containers hold is trusted once the store has changed.
	mapKept   = 10 * time.Minute
	mapReads  = 4 // at once: ingests come first
	mapLookup = 2000
)

func registerMap(api huma.API, s *server) {
	s.maps = &mapMaker{jobs: map[mapInput]*mapJob{}, turn: make(chan struct{}, 1)}
	huma.Register(api, huma.Operation{OperationID: "map", Method: http.MethodGet, Path: "/api/map", Summary: "Add up the sizes of all that refs or an object hold, however deep"}, s.mapOf)
}

// mapMaker makes maps, one at a time.
type mapMaker struct {
	mu   sync.Mutex
	jobs map[mapInput]*mapJob

	turn  chan struct{} // held by what uses the rest
	since time.Time
	news  reassemble.News
	held  map[reassemble.Hash]*holds
}

// holds is what a container holds.
type holds struct {
	own  sum // of its files that hold nothing
	kids map[reassemble.Hash]holding
	all  *sum // once added up
}

type holding struct{ n, size int64 }

type sum struct{ size, files int64 }

func (s *sum) add(o sum, times int64) { s.size += o.size * times; s.files += o.files * times }

type mapJob struct {
	asked      atomic.Int64 // Unix ns
	read, left atomic.Int64
	done       chan struct{}
	root       *MapNode
	err        error
}

func (s *server) mapOf(ctx context.Context, in *mapInput) (*mapOutput, error) {
	if _, ok := s.a.Store().(reassemble.MemberLister); !ok {
		return nil, huma.Error501NotImplemented("this store lists no members")
	}
	if in.ID != "" {
		if _, err := (&idInput{in.ID}).hash(); err != nil {
			return nil, err
		}
	}
	s.maps.mu.Lock()
	j := s.maps.jobs[*in]
	if j == nil {
		j = &mapJob{done: make(chan struct{})}
		s.maps.jobs[*in] = j
		go s.runMap(*in, j)
	}
	j.asked.Store(time.Now().UnixNano())
	s.maps.mu.Unlock()
	wait := time.NewTimer(mapWait)
	defer wait.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-wait.C:
		return &mapOutput{Map{Read: j.read.Load(), Left: j.left.Load()}}, nil
	case <-j.done:
	}
	if j.err != nil {
		return nil, notFound(j.err)
	}
	return &mapOutput{Map{Root: j.root, Read: j.read.Load()}}, nil
}

// runMap makes in's map, for as long as someone asks for it, and keeps it until they no longer do.
func (s *server) runMap(in mapInput, j *mapJob) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		m := &mapper{s: s, a: s.a, st: s.a.Store(), ml: s.a.Store().(reassemble.MemberLister), j: j}
		j.root, j.err = m.make(ctx, in)
		close(j.done)
	}()
	for {
		time.Sleep(mapLeft / 10)
		s.maps.mu.Lock()
		if time.Since(time.Unix(0, j.asked.Load())) > mapLeft {
			delete(s.maps.jobs, in)
			s.maps.mu.Unlock()
			return
		}
		s.maps.mu.Unlock()
	}
}

type mapper struct {
	s     *server
	a     *reassemble.Archive
	st    reassemble.Store
	ml    reassemble.MemberLister
	j     *mapJob
	least int64
}

// mapEntry is a file a container, or a folder of refs, holds.
type mapEntry struct {
	name  string
	apart bool // name is no path
	file  reassemble.Hash
	size  int64
	as    [][2]reassemble.Hash
}

func (m *mapper) make(ctx context.Context, in mapInput) (*MapNode, error) {
	select {
	case m.s.maps.turn <- struct{}{}:
		defer func() { <-m.s.maps.turn }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := m.refresh(); err != nil {
		return nil, err
	}
	root := &MapNode{Name: in.Prefix}
	var es []mapEntry
	above := map[reassemble.Hash]bool{}
	if in.ID != "" {
		h, err := reassemble.ParseHash(in.ID)
		if err != nil {
			return nil, err
		}
		size, err := m.a.Size(h)
		if err != nil {
			return nil, err
		}
		root.Name, root.ID, root.Packed = "", in.ID, size
		if es, err = m.list(ctx, h); err != nil {
			return nil, err
		}
	} else {
		if in.Prefix != "" && !strings.HasSuffix(in.Prefix, "/") {
			in.Prefix += "/"
		}
		refs, err := m.st.RefsWithPrefix(in.Prefix)
		if err != nil {
			return nil, err
		}
		for _, name := range slices.Sorted(maps.Keys(refs)) {
			size, err := m.a.Size(refs[name])
			if err != nil {
				return nil, err
			}
			es = append(es, mapEntry{name: name[len(in.Prefix):], file: refs[name], size: size, as: [][2]reassemble.Hash{{refs[name], refs[name]}}})
		}
		if es, err = m.join(es); err != nil {
			return nil, err
		}
	}
	if err := m.discover(ctx, es); err != nil {
		return nil, err
	}
	var t *mapDir
	if h, err := reassemble.ParseHash(in.ID); err == nil {
		if t, above, err = m.open(ctx, h, above); err != nil {
			return nil, err
		}
	} else {
		t = m.tree(es, above)
	}
	for _, el := range elements(in.Dir) {
		if t = t.dirs[el]; t == nil {
			return nil, reassemble.ErrNotFound
		}
		root.Name = el
	}
	m.least = t.sum.size / in.Parts
	var shown []*MapNode
	if err := m.show(ctx, root, t, above, &shown); err != nil {
		return nil, err
	}
	return root, m.describe(ctx, shown)
}

// refresh forgets what containers hold if it is old, and the store has changed since.
func (m *mapper) refresh() error {
	c := m.s.maps
	if c.held != nil && time.Since(c.since) < mapKept {
		return nil
	}
	var n reassemble.News
	if nc, ok := m.st.(reassemble.NewsCounter); ok {
		var err error
		if n, err = nc.News(); err != nil && !errors.Is(err, errors.ErrUnsupported) {
			return err
		} else if err == nil && c.held != nil && n == c.news {
			return nil
		}
	}
	c.held, c.since, c.news = map[reassemble.Hash]*holds{}, time.Now(), n
	return nil
}

// list is what file f holds: nothing if it is no container.
func (m *mapper) list(ctx context.Context, f reassemble.Hash) ([]mapEntry, error) {
	rs, err := m.st.Recipes(f)
	if err != nil {
		return nil, err
	}
	for seen := map[reassemble.Hash]bool{f: true}; ; {
		next, ok := decoded(m.a.Registry(), rs)
		if !ok || seen[next] {
			break
		}
		seen[next] = true
		if rs, err = m.st.Recipes(next); err != nil {
			return nil, err
		}
	}
	l := reassemble.ListMembers(rs)
	if l == nil {
		return nil, nil
	}
	fs, err := m.ml.MemberFiles(ctx, l.Members)
	if err != nil {
		return nil, err
	}
	es := make([]mapEntry, len(fs))
	for i, x := range fs {
		es[i] = mapEntry{name: l.Members[i].Name, apart: l.Members[i].Apart(), file: x.Member, size: x.Size, as: [][2]reassemble.Hash{{l.Members[i].Member, x.Member}}}
	}
	return m.join(es)
}

var numberedName = regexp.MustCompile(`^(.+)\.(?:\d+|[zZ]\d+)$`)

// join puts files joined from parts among es in the place of those.
func (m *mapper) join(es []mapEntry) ([]mapEntry, error) {
	stems := map[string][]int{}
	for i, e := range es {
		if g := numberedName.FindStringSubmatch(e.name); g != nil && !e.apart {
			stems[g[1]] = append(stems[g[1]], i)
		}
	}
	if len(stems) == 0 {
		return es, nil
	}
	for i, e := range es { // the first or last part may have no number
		for _, stem := range []string{e.name, strings.TrimSuffix(e.name, path.Ext(e.name))} {
			if is := stems[stem]; is != nil && !slices.Contains(is, i) {
				stems[stem] = append(is, i)
				break
			}
		}
	}
	gone := map[int]bool{}
	var made []mapEntry
	for _, stem := range slices.Sorted(maps.Keys(stems)) {
		is := stems[stem]
		if len(is) < 2 {
			continue
		}
		has := map[reassemble.Hash][]int{}
		var hs []reassemble.Hash
		for _, i := range is {
			f := es[i].file
			rs, err := m.st.Recipes(f)
			if err != nil {
				return nil, err
			}
			hs = append(hs, f)
			has[f] = append(has[f], i)
			if l := reassemble.ListMembers(rs); l != nil && len(l.Members) == 1 { // the span a part of an image carries
				hs = append(hs, l.Members[0].Member)
				has[l.Members[0].Member] = append(has[l.Members[0].Member], i)
			}
		}
		for _, h := range hs {
			vs, err := m.st.Views(h)
			if err != nil {
				return nil, err
			}
			for _, v := range vs {
				if v.By != "join@1" {
					continue
				}
				parts, err := m.partsOf(v.ID)
				if err != nil {
					return nil, err
				}
				if len(parts) == 0 || slices.ContainsFunc(parts, func(p reassemble.Hash) bool { return has[p] == nil }) {
					continue // of another release, whose first part is the same
				}
				size, err := m.a.Size(v.ID)
				if err != nil {
					return nil, err
				}
				j := mapEntry{name: stem[:strings.LastIndexByte(stem, '/')+1] + v.Name, file: v.ID, size: size}
				for _, p := range parts {
					for _, i := range has[p] {
						if !gone[i] {
							gone[i] = true
							j.as = append(j.as, es[i].as...)
						}
					}
				}
				if len(j.as) > 0 {
					made = append(made, j)
				}
			}
		}
	}
	var out []mapEntry
	for i, e := range es {
		if !gone[i] {
			out = append(out, e)
		}
	}
	return append(out, made...), nil
}

// partsOf is the parts h was joined from.
func (m *mapper) partsOf(h reassemble.Hash) ([]reassemble.Hash, error) {
	rs, err := m.st.Recipes(h)
	if err != nil {
		return nil, err
	}
	var out []reassemble.Hash
	for _, r := range rs {
		if r.Meta == nil || r.Meta.Analyzer != "join" {
			continue
		}
		for _, in := range r.Inputs {
			if in.Ref != nil {
				out = append(out, in.Ref.ID)
			}
		}
		break
	}
	return out, nil
}

// discover reads every container under es not read before, each once.
func (m *mapper) discover(ctx context.Context, es []mapEntry) error {
	held := m.s.maps.held
	seen := map[reassemble.Hash]bool{}
	todo, err := m.containers(ctx, es, seen)
	if err != nil {
		return err
	}
	for len(todo) > 0 {
		m.j.left.Store(int64(len(todo)))
		var mu sync.Mutex
		var wg sync.WaitGroup
		var first error
		var next []reassemble.Hash
		work := make(chan reassemble.Hash)
		for range mapReads {
			wg.Go(func() {
				for h := range work {
					mu.Lock()
					x, bad := held[h], first != nil
					mu.Unlock()
					if bad {
						continue
					}
					if x == nil {
						var err error
						if x, err = m.holdsOf(ctx, h); err != nil {
							mu.Lock()
							first = cmp.Or(first, err)
							mu.Unlock()
							continue
						}
					}
					mu.Lock()
					held[h] = x
					for k := range x.kids {
						if !seen[k] {
							seen[k] = true
							next = append(next, k)
						}
					}
					mu.Unlock()
					m.j.read.Add(1)
					m.j.left.Add(-1)
				}
			})
		}
		for _, h := range todo {
			work <- h
		}
		close(work)
		wg.Wait()
		if err := cmp.Or(ctx.Err(), first); err != nil {
			return err
		}
		todo = next
	}
	m.j.left.Store(0)
	return nil
}

// containers is those of es' files that are containers, each once and not in seen.
func (m *mapper) containers(ctx context.Context, es []mapEntry, seen map[reassemble.Hash]bool) ([]reassemble.Hash, error) {
	lists, err := m.lists(ctx, es)
	if err != nil {
		return nil, err
	}
	var out []reassemble.Hash
	for h := range lists {
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, nil
}

// lists is those of es' files that are containers.
func (m *mapper) lists(ctx context.Context, es []mapEntry) (map[reassemble.Hash]bool, error) {
	asked, out := map[reassemble.Hash]bool{{}: true}, map[reassemble.Hash]bool{}
	var hs []reassemble.Hash
	for _, e := range es {
		if !asked[e.file] {
			asked[e.file] = true
			hs = append(hs, e.file)
		}
	}
	for some := range slices.Chunk(hs, mapLookup) {
		infos, err := m.ml.ObjectInfos(ctx, some)
		if err != nil {
			return nil, err
		}
		for h, i := range infos {
			if i.Lists {
				out[h] = true
			}
		}
	}
	return out, nil
}

func (m *mapper) holdsOf(ctx context.Context, h reassemble.Hash) (*holds, error) {
	es, err := m.list(ctx, h)
	if err != nil {
		return nil, err
	}
	lists, err := m.lists(ctx, es)
	if err != nil {
		return nil, err
	}
	x := &holds{kids: map[reassemble.Hash]holding{}}
	for _, e := range es {
		if lists[e.file] {
			x.kids[e.file] = holding{x.kids[e.file].n + 1, e.size}
		} else {
			x.own.add(sum{e.size, 1}, 1)
		}
	}
	return x, nil
}

// totalOf adds up what h, of size bytes, holds. One of those above it, in itself, is a file.
func (m *mapper) totalOf(h reassemble.Hash, size int64, above map[reassemble.Hash]bool) sum {
	x := m.s.maps.held[h]
	if x == nil || above[h] {
		return sum{size, 1}
	}
	if x.all != nil {
		return *x.all
	}
	above[h] = true
	all := x.own
	for k, n := range x.kids {
		all.add(m.totalOf(k, n.size, above), n.n)
	}
	delete(above, h)
	x.all = &all
	return all
}

// mapDir is a folder in a container.
type mapDir struct {
	sum   sum
	dirs  map[string]*mapDir
	files []mapFile
}

type mapFile struct {
	mapEntry
	base string
	sum  sum
}

// elements is p split; "." and ".." are names, not steps: archives have folders so named.
func elements(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
}

func (m *mapper) tree(es []mapEntry, above map[reassemble.Hash]bool) *mapDir {
	root := &mapDir{}
	for _, e := range es {
		at, f := root, mapFile{mapEntry: e, base: e.name, sum: m.totalOf(e.file, e.size, above)}
		root.sum.add(f.sum, 1)
		if els := elements(e.name); !e.apart && len(els) > 0 {
			f.base = els[len(els)-1]
			for _, el := range els[:len(els)-1] {
				if at.dirs == nil {
					at.dirs = map[string]*mapDir{}
				}
				if at.dirs[el] == nil {
					at.dirs[el] = &mapDir{}
				}
				at = at.dirs[el]
				at.sum.add(f.sum, 1)
			}
		}
		at.files = append(at.files, f)
	}
	return root
}

// show makes n what t is, down to files of m.least bytes. shown gets each file and container.
func (m *mapper) show(ctx context.Context, n *MapNode, t *mapDir, above map[reassemble.Hash]bool, shown *[]*MapNode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	n.Size, n.Files = t.sum.size, t.sum.files
	var small sum
	for name, d := range t.dirs {
		if d.sum.size < m.least || d.sum.size == 0 {
			small.add(d.sum, 1)
			continue
		}
		k := &MapNode{Name: name}
		if err := m.show(ctx, k, d, above, shown); err != nil {
			return err
		}
		n.Kids = append(n.Kids, k)
	}
	for _, f := range t.files {
		if f.sum.size < m.least || f.sum.size == 0 {
			small.add(f.sum, 1)
			continue
		}
		k := &MapNode{Name: f.base, Size: f.sum.size, as: f.as}
		if f.file != (reassemble.Hash{}) {
			k.ID = f.file.String()
			*shown = append(*shown, k)
		}
		if m.s.maps.held[f.file] != nil && !above[f.file] {
			in, within, err := m.open(ctx, f.file, above)
			if err != nil {
				return err
			}
			k.Packed = f.size
			if err := m.show(ctx, k, in, within, shown); err != nil {
				return err
			}
		}
		n.Kids = append(n.Kids, k)
	}
	slices.SortFunc(n.Kids, func(x, y *MapNode) int { return cmp.Or(cmp.Compare(y.Size, x.Size), cmp.Compare(x.Name, y.Name)) })
	if small.files > 0 {
		n.Kids = append(n.Kids, &MapNode{Name: strconv.FormatInt(small.files, 10) + " small", Size: small.size, Files: small.files, Small: true})
	}
	return nil
}

// open is what container h holds, and above with it. One file with no name, as a gzip's may be, that
// is a container itself is passed through.
func (m *mapper) open(ctx context.Context, h reassemble.Hash, above map[reassemble.Hash]bool) (*mapDir, map[reassemble.Hash]bool, error) {
	above = maps.Clone(above)
	for {
		es, err := m.list(ctx, h)
		if err != nil {
			return nil, nil, err
		}
		above[h] = true
		if len(es) != 1 || es[0].name != "" || m.s.maps.held[es[0].file] == nil || above[es[0].file] {
			return m.tree(es, above), above, nil
		}
		h = es[0].file
	}
}

// describe says of each of ns how it is stored, and in how many places.
func (m *mapper) describe(ctx context.Context, ns []*MapNode) error {
	stored := map[string]string{}
	for _, n := range ns {
		if err := ctx.Err(); err != nil {
			return err
		}
		if n.Packed > 0 {
			continue
		}
		how, ok := stored[n.ID]
		if !ok {
			h, err := reassemble.ParseHash(n.ID)
			if err == nil {
				how, err = m.stored(h)
			}
			if err != nil {
				return err
			}
			stored[n.ID] = how
		}
		n.Stored = how
	}
	places := map[reassemble.Hash]int{}
	var hs []reassemble.Hash
	ask := func(h reassemble.Hash) {
		if _, ok := places[h]; !ok && h != (reassemble.Hash{}) {
			places[h] = 0
			hs = append(hs, h)
		}
	}
	for _, n := range ns {
		for _, as := range n.as {
			ask(as[0])
			ask(as[1])
		}
	}
	in := map[reassemble.Hash][]reassemble.Hash{} // what each is, compressed or encrypted
	for some := range slices.Chunk(slices.Clone(hs), mapLookup) {
		enc, err := m.ml.EncodingsOf(ctx, some)
		if err != nil {
			return err
		}
		for h, es := range enc {
			for _, e := range es {
				in[h] = append(in[h], e.ID)
				ask(e.ID)
			}
		}
	}
	for some := range slices.Chunk(hs, mapLookup) {
		held, err := m.ml.MembershipsOfAll(ctx, some)
		if err != nil {
			return err
		}
		refs, err := m.ml.RefsOfAll(ctx, some)
		if err != nil {
			return err
		}
		for _, h := range some {
			places[h] = len(held[h]) + len(refs[h])
		}
	}
	for _, n := range ns {
		least := 0
		for _, as := range n.as { // of a file joined from parts, where all of them are
			seen := map[reassemble.Hash]bool{as[0]: true, as[1]: true}
			for _, h := range slices.Concat(in[as[0]], in[as[1]]) {
				seen[h] = true
			}
			all := 0
			for h := range seen {
				all += places[h]
			}
			if least == 0 || all < least {
				least = all
			}
		}
		if least > 1 {
			n.Places = least
		}
	}
	return nil
}

func (m *mapper) stored(h reassemble.Hash) (string, error) {
	if _, err := m.st.BlobSize(h); err == nil {
		return "bytes", nil
	} else if !errors.Is(err, reassemble.ErrNotFound) {
		return "", err
	}
	rs, err := m.st.Recipes(h)
	if err != nil {
		return "", err
	}
	for _, r := range rs {
		if r.Meta != nil && (r.Meta.Analyzer == "delta" || r.Meta.Analyzer == "delta-chunks") {
			return "difference", nil
		}
	}
	return "built", nil
}
