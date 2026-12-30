package browse

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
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
	Size  int64  `json:"size" doc:"a file's or container's own, or of all the files in a folder"`
	Files int64  `json:"files,omitempty" doc:"how many are in it, of a folder or a container; those in containers in it are not counted"`
	ID    string `json:"id,omitempty" doc:"the object it is; empty for a folder"`
	// Container may have no Kids: what is in a small one is not looked up.
	Container bool       `json:"container,omitempty" doc:"it can be mapped itself"`
	Held      int64      `json:"held,omitempty" doc:"the sizes of the files in a container added up: kids are shares of this"`
	Stored    string     `json:"stored,omitempty" enum:"bytes,difference,built" doc:"how a file, or a container without kids, is stored"`
	Places    int        `json:"places,omitempty" doc:"how many places in the store hold the object, if more than one"`
	Small     bool       `json:"small,omitempty" doc:"several files, each too small to be shown"`
	Kids      []*MapNode `json:"kids,omitempty" doc:"what it holds, largest first"`

	as [][2]reassemble.Hash // the objects it is in its container, and the files those decode to
}

// clone is a copy of n as it is now.
func (n *MapNode) clone() *MapNode {
	c := *n
	c.Kids = make([]*MapNode, len(n.Kids))
	for i, k := range n.Kids {
		c.Kids[i] = k.clone()
	}
	return &c
}

// Map is a map, or how far making it has got.
type Map struct {
	Root *MapNode `json:"root,omitempty" doc:"absent while it is being made: ask again"`
	// Draft has the sizes Root will: only what is in containers not read yet is missing.
	Draft *MapNode `json:"draft,omitempty" doc:"while it is being made, as much as there is, but not how anything is stored"`
	// Read and Left count containers.
	Read int64 `json:"read" doc:"containers read so far"`
	Left int64 `json:"left" doc:"those found and still to be read"`
}

type mapInput struct {
	Prefix string `query:"prefix" doc:"the folder of refs to map; empty for all"`
	ID     string `query:"id" doc:"the object to map, instead of refs"`
	Dir    string `query:"dir" doc:"the folder in that object"`
	Parts  int64  `query:"parts" default:"10000" minimum:"1" maximum:"400000" doc:"what is under one such part of the whole is shown together"`
}

type mapOutput struct{ Body Map }

const (
	// mapFirst is how long the first request for a map waits for it, and mapWait how long the
	// next do, before they say how far it is.
	mapFirst = 200 * time.Millisecond
	mapWait  = time.Second
	// mapLeft is how long after it was last asked for a map is given up.
	mapLeft = 5 * time.Second
	// mapDraft is how often a draft is made.
	mapDraft = 500 * time.Millisecond
	// mapOpen is the part of the whole a container is at least, for what is in it to be read,
	// and mapOpens how many are read at most, the largest first: what a map costs.
	mapOpen   = 1. / 1000
	mapOpens  = 1000
	mapReads  = 4 // at once: ingests come first
	mapLookup = 2000
)

func registerMap(api huma.API, s *server) {
	s.maps = &mapMaker{jobs: map[mapInput]*mapJob{}}
	huma.Register(api, huma.Operation{OperationID: "map", Method: http.MethodGet, Path: "/api/map", Summary: "The sizes of what refs or an object hold, and of what is in the larger containers there"}, s.mapOf)
}

// mapMaker makes maps.
type mapMaker struct {
	mu   sync.Mutex
	jobs map[mapInput]*mapJob
}

type sum struct{ size, files int64 }

func (s *sum) add(o sum) { s.size += o.size; s.files += o.files }

type mapJob struct {
	asked      atomic.Int64 // Unix ns
	read, left atomic.Int64
	draft      atomic.Pointer[MapNode]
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
	j, patience := s.maps.jobs[*in], mapWait
	if j == nil {
		j, patience = &mapJob{done: make(chan struct{})}, mapFirst
		s.maps.jobs[*in] = j
		go s.runMap(*in, j)
	}
	j.asked.Store(time.Now().UnixNano())
	s.maps.mu.Unlock()
	wait := time.NewTimer(patience)
	defer wait.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-wait.C:
		return &mapOutput{Map{Draft: j.draft.Load(), Read: j.read.Load(), Left: j.left.Load()}}, nil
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
	s    *server
	a    *reassemble.Archive
	st   reassemble.Store
	ml   reassemble.MemberLister
	j    *mapJob
	part float64 // of the whole, under which things are shown together

	shown []*MapNode // each file and container
	boxes []*mapBox  // those not looked up yet
	todo  []*mapBox  // the containers to read, largest first
}

// mapBox is a file as drawn.
type mapBox struct {
	n     *MapNode
	file  reassemble.Hash
	part  float64 // of the whole it is drawn as
	above map[reassemble.Hash]bool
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
	root, above := &MapNode{Name: in.Prefix}, map[reassemble.Hash]bool{}
	m.part = 1 / float64(in.Parts)
	var t *mapDir
	if in.ID != "" {
		h, err := reassemble.ParseHash(in.ID)
		if err != nil {
			return nil, err
		}
		if root.Size, err = m.a.Size(h); err != nil {
			return nil, err
		}
		root.Name, root.ID = "", in.ID
		if t, above, err = m.open(ctx, h, above); err != nil {
			return nil, err
		}
		if len(t.files)+len(t.dirs) > 0 {
			root.Container, root.Held, root.Files = true, t.sum.size, t.sum.files
		}
	} else {
		if in.Prefix != "" && !strings.HasSuffix(in.Prefix, "/") {
			in.Prefix += "/"
		}
		es, err := m.refs(ctx, in.Prefix)
		if err != nil {
			return nil, err
		}
		t = tree(es)
		root.Size, root.Files = t.sum.size, t.sum.files
	}
	for _, el := range elements(in.Dir) {
		if t = t.dirs[el]; t == nil {
			return nil, reassemble.ErrNotFound
		}
		root = &MapNode{Name: el, Size: t.sum.size, Files: t.sum.files}
	}
	m.show(root, t, 1, above)
	if err := m.fill(ctx, root); err != nil {
		return nil, err
	}
	m.j.draft.Store(root.clone()) // describe writes to root
	return root, m.describe(ctx, m.shown)
}

// refs is the refs under prefix.
func (m *mapper) refs(ctx context.Context, prefix string) ([]mapEntry, error) {
	refs, err := m.st.RefsWithPrefix(prefix)
	if err != nil {
		return nil, err
	}
	infos, err := m.infos(ctx, slices.Collect(maps.Values(refs)))
	if err != nil {
		return nil, err
	}
	es := make([]mapEntry, 0, len(refs))
	for _, name := range slices.Sorted(maps.Keys(refs)) {
		h := refs[name]
		i, ok := infos[h]
		if !ok {
			return nil, fmt.Errorf("%w: %s", reassemble.ErrNotFound, h)
		}
		es = append(es, mapEntry{name: name[len(prefix):], file: h, size: i.Size, as: [][2]reassemble.Hash{{h, h}}})
	}
	return m.join(es)
}

// infos is ObjectInfos of any number of objects.
func (m *mapper) infos(ctx context.Context, hs []reassemble.Hash) (map[reassemble.Hash]reassemble.ObjectInfo, error) {
	slices.SortFunc(hs, func(x, y reassemble.Hash) int { return bytes.Compare(x[:], y[:]) })
	out := map[reassemble.Hash]reassemble.ObjectInfo{}
	for some := range slices.Chunk(slices.Compact(hs), mapLookup) {
		infos, err := m.ml.ObjectInfos(ctx, some)
		if err != nil {
			return nil, err
		}
		maps.Copy(out, infos)
	}
	return out, nil
}

// fill puts what containers hold in those of root's boxes that are, the largest first.
func (m *mapper) fill(ctx context.Context, root *MapNode) error {
	var drafted time.Time
	for read := 0; ; {
		if err := m.sort(ctx); err != nil {
			return err
		}
		now := m.todo[:min(len(m.todo), mapReads, mapOpens-read)]
		m.todo = m.todo[len(now):]
		m.j.left.Store(int64(min(len(now)+len(m.todo), mapOpens-read)))
		if len(now) == 0 {
			return nil
		}
		if time.Since(drafted) >= mapDraft {
			m.j.draft.Store(root.clone())
			drafted = time.Now()
		}
		type opened struct {
			t     *mapDir
			above map[reassemble.Hash]bool
			err   error
		}
		in := make([]opened, len(now))
		var wg sync.WaitGroup
		for i, b := range now {
			wg.Go(func() { in[i].t, in[i].above, in[i].err = m.open(ctx, b.file, b.above) })
		}
		wg.Wait()
		for i, b := range now {
			if err := in[i].err; err != nil {
				return err
			}
			b.n.Held, b.n.Files = in[i].t.sum.size, in[i].t.sum.files
			m.show(b.n, in[i].t, b.part, in[i].above)
		}
		read += len(now)
		m.j.read.Store(int64(read))
	}
}

// sort looks up m.boxes, and puts the containers among them that are to be read in m.todo.
func (m *mapper) sort(ctx context.Context) error {
	hs := make([]reassemble.Hash, len(m.boxes))
	for i, b := range m.boxes {
		hs[i] = b.file
	}
	infos, err := m.infos(ctx, hs)
	if err != nil {
		return err
	}
	for _, b := range m.boxes {
		if !infos[b.file].Lists || b.above[b.file] {
			continue
		}
		if b.n.Container = true; b.part >= mapOpen {
			m.todo = append(m.todo, b)
		}
	}
	m.boxes = nil
	slices.SortStableFunc(m.todo, func(x, y *mapBox) int { return cmp.Compare(y.part, x.part) })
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

// mapDir is a folder in a container.
type mapDir struct {
	sum   sum
	dirs  map[string]*mapDir
	files []mapFile
}

type mapFile struct {
	mapEntry
	base string
}

// elements is p split; "." and ".." are names, not steps: archives have folders so named.
func elements(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
}

func tree(es []mapEntry) *mapDir {
	root := &mapDir{}
	for _, e := range es {
		at, f, one := root, mapFile{mapEntry: e, base: e.name}, sum{e.size, 1}
		root.sum.add(one)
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
				at.sum.add(one)
			}
		}
		at.files = append(at.files, f)
	}
	return root
}

// show puts what is in t in n, drawn as part of the whole.
func (m *mapper) show(n *MapNode, t *mapDir, part float64, above map[reassemble.Hash]bool) {
	var small sum
	// of is the part of the whole size is, or 0 if that is too small to be shown.
	of := func(size int64) float64 {
		if size == 0 {
			return 0
		}
		if p := part * float64(size) / float64(t.sum.size); p >= m.part {
			return p
		}
		return 0
	}
	for name, d := range t.dirs {
		p := of(d.sum.size)
		if p == 0 {
			small.add(d.sum)
			continue
		}
		k := &MapNode{Name: name, Size: d.sum.size, Files: d.sum.files}
		m.show(k, d, p, above)
		n.Kids = append(n.Kids, k)
	}
	for _, f := range t.files {
		p := of(f.size)
		if p == 0 {
			small.add(sum{f.size, 1})
			continue
		}
		k := &MapNode{Name: f.base, Size: f.size, as: f.as}
		if f.file != (reassemble.Hash{}) {
			k.ID = f.file.String()
			m.shown = append(m.shown, k)
			m.boxes = append(m.boxes, &mapBox{k, f.file, p, above})
		}
		n.Kids = append(n.Kids, k)
	}
	slices.SortFunc(n.Kids, func(x, y *MapNode) int { return cmp.Or(cmp.Compare(y.Size, x.Size), cmp.Compare(x.Name, y.Name)) })
	if small.files > 0 {
		n.Kids = append(n.Kids, &MapNode{Name: strconv.FormatInt(small.files, 10) + " small", Size: small.size, Files: small.files, Small: true})
	}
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
		if len(es) != 1 || es[0].name != "" || above[es[0].file] {
			return tree(es), above, nil
		}
		infos, err := m.ml.ObjectInfos(ctx, []reassemble.Hash{es[0].file})
		if err != nil {
			return nil, nil, err
		}
		if !infos[es[0].file].Lists {
			return tree(es), above, nil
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
		if len(n.Kids) > 0 {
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
