// Package browse serves a store for development: a page to look through its refs and the
// objects inside them, and the JSON API it uses (OpenAPI at /openapi.json, docs at /docs).
// Reads take what any read takes (pins, range tables), so it is not for a store others write
// to at once.
package browse

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	reassemble "github.com/W-Floyd/go-reassemble"
)

//go:embed page.html
var page []byte

// Ref is a named object.
type Ref struct {
	Name string `json:"name"`
	ID   string `json:"id"`
	Size int64  `json:"size"`
}

// Member is a file a container holds.
type Member struct {
	Path string `json:"path" doc:"its path in the container"`
	ID   string `json:"id" doc:"empty for an empty file, which is no object"`
	Size int64  `json:"size"`
}

// Recipe is how an object is built, in brief.
type Recipe struct {
	Op       string `json:"op"`
	Analyzer string `json:"analyzer,omitempty"`
	Inputs   int    `json:"inputs"`
}

// View is content an analyzer derived from an object.
type View struct {
	Name string `json:"name"`
	By   string `json:"by"`
	ID   string `json:"id"`
}

// Object is what the store knows of one object.
type Object struct {
	ID   string `json:"id"`
	Size int64  `json:"size"`
	Blob bool   `json:"blob" doc:"stored as bytes, not built"`
	// Decoded is the object it decodes to (an encrypted or recompressed object's content),
	// whose members Members lists.
	Decoded string   `json:"decoded,omitempty"`
	Recipes []Recipe `json:"recipes"`
	Members []Member `json:"members" doc:"what it holds, if a container"`
	Views   []View   `json:"views"`
}

type server struct {
	a *reassemble.Archive
	p Pending // nil if none is known

	maps *mapMaker
}

// Handler serves a's store.
func Handler(a *reassemble.Archive, opts ...Option) http.Handler {
	s := &server{a: a}
	for _, o := range opts {
		o(s)
	}
	mux := http.NewServeMux()
	api := humago.New(mux, huma.DefaultConfig("reassemble browse", "1"))
	huma.Register(api, huma.Operation{OperationID: "refs", Method: http.MethodGet, Path: "/api/refs", Summary: "List the refs under a prefix, one level of their names"}, s.refs)
	huma.Register(api, huma.Operation{OperationID: "object", Method: http.MethodGet, Path: "/api/objects/{id}", Summary: "Describe an object"}, s.object)
	huma.Register(api, huma.Operation{OperationID: "search", Method: http.MethodGet, Path: "/api/search", Summary: "Find files by path, in every ref"}, s.search)
	registerPlan(api, s)
	registerMap(api, s)
	huma.Register(api, huma.Operation{OperationID: "content", Method: http.MethodGet, Path: "/api/objects/{id}/content", Summary: "Read an object's bytes (Range requests honoured)"}, s.content)
	registerParcel(mux, s)
	if s.p != nil {
		mux.HandleFunc("GET /api/pending", s.pending)
		huma.Register(api, huma.Operation{OperationID: "partial", Method: http.MethodGet, Path: "/api/pending/members", Summary: "List what is found so far in a file being stored"}, s.partial)
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
	})
	return mux
}

type refsInput struct {
	Prefix string `query:"prefix" doc:"the folder to list: names start with it and a /; empty for the top"`
}

// RefDir is the refs under a prefix, one level down: names split on "/".
type RefDir struct {
	Dirs []string `json:"dirs" doc:"the next elements of the names longer than one, sorted"`
	Refs []Ref    `json:"refs" doc:"the refs named the prefix and one element, by name"`
	// Pending are WithPending's.
	Pending []PendingFile `json:"pending,omitempty" doc:"files so named still to be stored, by name"`
}

type refsOutput struct{ Body RefDir }

// refChildren is a store that lists one level of ref names without reading the refs below.
type refChildren interface {
	RefChildren(prefix string) (dirs []string, refs map[string]reassemble.Hash, err error)
}

func (s *server) refs(_ context.Context, in *refsInput) (*refsOutput, error) {
	if in.Prefix != "" && !strings.HasSuffix(in.Prefix, "/") {
		in.Prefix += "/"
	}
	var dirs []string
	var refs map[string]reassemble.Hash
	var err error
	if rc, ok := s.a.Store().(refChildren); ok {
		dirs, refs, err = rc.RefChildren(in.Prefix)
	} else {
		dirs, refs, err = childrenOf(s.a.Store(), in.Prefix)
	}
	if err != nil {
		return nil, err
	}
	out := &refsOutput{Body: RefDir{Dirs: dirs, Refs: []Ref{}}}
	if out.Body.Dirs == nil {
		out.Body.Dirs = []string{}
	}
	slices.Sort(out.Body.Dirs)
	for name, h := range refs {
		size, err := s.a.Size(h)
		if err != nil {
			return nil, err
		}
		out.Body.Refs = append(out.Body.Refs, Ref{name, h.String(), size})
	}
	slices.SortFunc(out.Body.Refs, func(x, y Ref) int { return strings.Compare(x.Name, y.Name) })
	s.addPending(in.Prefix, &out.Body)
	return out, nil
}

// childrenOf is RefChildren from every ref under prefix.
func childrenOf(st reassemble.Store, prefix string) ([]string, map[string]reassemble.Hash, error) {
	all, err := st.RefsWithPrefix(prefix)
	if err != nil {
		return nil, nil, err
	}
	var dirs []string
	refs := map[string]reassemble.Hash{}
	seen := map[string]bool{}
	for name, h := range all {
		el, _, isDir := strings.Cut(name[len(prefix):], "/")
		switch {
		case !isDir:
			refs[name] = h
		case !seen[el]:
			seen[el] = true
			dirs = append(dirs, el)
		}
	}
	return dirs, refs, nil
}

type idInput struct {
	ID string `path:"id" doc:"the object's identity hash, hex"`
}

func (in *idInput) hash() (reassemble.Hash, error) {
	h, err := reassemble.ParseHash(in.ID)
	if err != nil {
		return h, huma.Error400BadRequest("bad id", err)
	}
	return h, nil
}

type objectOutput struct{ Body Object }

func (s *server) object(_ context.Context, in *idInput) (*objectOutput, error) {
	h, err := in.hash()
	if err != nil {
		return nil, err
	}
	st := s.a.Store()
	size, err := s.a.Size(h)
	if err != nil {
		return nil, notFound(err)
	}
	o := Object{ID: h.String(), Size: size, Recipes: []Recipe{}, Members: []Member{}, Views: []View{}}
	_, err = st.BlobSize(h)
	o.Blob = err == nil
	rs, err := st.Recipes(h)
	if err != nil {
		return nil, err
	}
	for _, r := range rs {
		rec := Recipe{Op: r.Op, Inputs: len(r.Inputs)}
		if r.Meta != nil {
			rec.Analyzer = r.Meta.Analyzer
		}
		o.Recipes = append(o.Recipes, rec)
	}
	content, members, err := membersOf(s.a.Registry(), st, h, rs)
	if err != nil {
		return nil, err
	}
	if content != h {
		o.Decoded = content.String()
	}
	for _, m := range members {
		o.Members = append(o.Members, Member{m.path, idOf(m.id), m.size})
	}
	vs, err := st.Views(content)
	if err != nil {
		return nil, err
	}
	for _, v := range vs {
		o.Views = append(o.Views, View{v.Name, v.By, v.ID.String()})
	}
	return &objectOutput{o}, nil
}

type member struct {
	path string
	id   reassemble.Hash // zero for an empty file
	size int64
}

// idOf is h as the API gives it: "" for the zero hash an empty file has.
func idOf(h reassemble.Hash) string {
	if h == (reassemble.Hash{}) {
		return ""
	}
	return h.String()
}

// membersOf is what h, of recipes rs, holds, as tree lays it out: the members of the content
// it decodes to (through any number of decoders), and that content.
func membersOf(reg *reassemble.Registry, st reassemble.Store, h reassemble.Hash, rs []*reassemble.Recipe) (reassemble.Hash, []member, error) {
	content, seen := h, map[reassemble.Hash]bool{h: true}
	for {
		next, ok := decoded(reg, rs)
		if !ok || seen[next] {
			break
		}
		seen[next] = true
		content = next
		var err error
		if rs, err = st.Recipes(next); err != nil {
			return content, nil, err
		}
	}
	var out []member
	for _, m := range reassemble.FirstMembers(rs) {
		out = append(out, member{m.Path, m.Member, m.Size})
	}
	return content, out, nil
}

// decoded is the content one of rs decodes its object to, if any.
func decoded(reg *reassemble.Registry, rs []*reassemble.Recipe) (reassemble.Hash, bool) {
	for _, r := range rs {
		if h, ok := reg.Encoded(r); ok {
			return h, true
		}
	}
	return reassemble.Hash{}, false
}

func notFound(err error) error {
	if errors.Is(err, reassemble.ErrNotFound) {
		return huma.Error404NotFound(err.Error())
	}
	return err
}

type contentInput struct {
	ID       string `path:"id" doc:"the object's identity hash, hex"`
	Name     string `query:"name" doc:"a file name: the type served is guessed from it, and a download saved as it"`
	Download bool   `query:"download" doc:"ask the browser to save it, not show it"`
}

func (s *server) content(_ context.Context, in *contentInput) (*huma.StreamResponse, error) {
	h, err := (&idInput{in.ID}).hash()
	if err != nil {
		return nil, err
	}
	size, err := s.a.Size(h)
	if err != nil {
		return nil, notFound(err)
	}
	name := path.Base("/" + in.Name)
	return &huma.StreamResponse{Body: func(hc huma.Context) {
		r, w := humago.Unwrap(hc)
		if in.Name == "" || mime.TypeByExtension(path.Ext(name)) == "" {
			// Shown as text if it is, rather than sniffed into HTML that would run here.
			w.Header().Set("Content-Type", "application/octet-stream")
			if !in.Download {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			}
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		disp := "inline"
		if in.Download {
			disp = "attachment"
		}
		if in.Name != "" {
			disp += "; filename*=UTF-8''" + url.PathEscape(name)
		}
		w.Header().Set("Content-Disposition", disp)
		rs := &ranges{ctx: r.Context(), a: s.a, h: h, size: size}
		defer rs.close()
		http.ServeContent(w, r, name, time.Time{}, rs)
	}}, nil
}

// ranges reads an object from wherever it was last sought, through one OpenRange to its
// end: http.ServeContent seeks to a range's start and reads it through.
type ranges struct {
	ctx  context.Context
	a    *reassemble.Archive
	h    reassemble.Hash
	size int64
	pos  int64
	r    io.ReadCloser
}

func (r *ranges) Read(p []byte) (int, error) {
	if r.pos >= r.size {
		return 0, io.EOF
	}
	if r.r == nil {
		rc, err := r.a.OpenRange(r.ctx, r.h, r.pos, r.size-r.pos)
		if err != nil {
			return 0, err
		}
		r.r = rc
	}
	n, err := r.r.Read(p)
	r.pos += int64(n)
	return n, err
}

func (r *ranges) Seek(off int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		off += r.pos
	case io.SeekEnd:
		off += r.size
	}
	if off < 0 {
		return 0, fmt.Errorf("browse: seek to %d", off)
	}
	if off != r.pos {
		r.close()
	}
	r.pos = off
	return off, nil
}

// close lets go of the range open, if any.
func (r *ranges) close() {
	if r.r != nil {
		r.r.Close()
		r.r = nil
	}
}
