package browse

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// PendingFile is a file on its way into the store, under no ref yet, or replacing what is.
type PendingFile struct {
	Name  string `json:"name"`
	Size  int64  `json:"size" doc:"so far, if it is being written"`
	State string `json:"state" enum:"open,waiting,storing,checking,failed,ignored"`
}

// Pending is where files wait to be stored, by the names their refs will have.
type Pending interface {
	// PendingChildren is as a store's RefChildren.
	PendingChildren(prefix string) (dirs []string, files []PendingFile)
	// OpenPending opens a file waiting, as it is: fs.ErrNotExist if none is by that name.
	OpenPending(name string) (*os.File, error)
	// PartialOf is what is stored of a file waiting, nil if it is not being stored; not ok if none
	// is by that name.
	PartialOf(name string) (p *reassemble.Partial, ok bool)
}

// Option changes what a Handler serves.
type Option func(*server)

// WithPending lists p's files beside the refs, and serves their bytes.
func WithPending(p Pending) Option { return func(s *server) { s.p = p } }

func (s *server) addPending(prefix string, d *RefDir) {
	if s.p == nil {
		return
	}
	dirs, files := s.p.PendingChildren(prefix)
	d.Dirs = append(d.Dirs, dirs...)
	slices.Sort(d.Dirs)
	d.Dirs = slices.Compact(d.Dirs)
	slices.SortFunc(files, func(x, y PendingFile) int { return strings.Compare(x.Name, y.Name) })
	d.Pending = files
}

// PartialDir is what is found so far in a file being stored, or in one in it.
type PartialDir struct {
	// ID is set once it, or one it is in, is stored: all that holds is under that, and Path is its
	// path, none for the file itself.
	ID    string `json:"id,omitempty"`
	Path  string `json:"path,omitempty"`
	Size  int64  `json:"size"`
	State string `json:"state" enum:"waiting,storing,stored"`
	// Found is how many members there are so far, of which Members are the first.
	Found   int             `json:"found"`
	Members []PartialMember `json:"members"`
}

type PartialMember struct {
	Path  string `json:"path"`
	Size  int64  `json:"size"`
	ID    string `json:"id,omitempty" doc:"once it is stored"`
	Holds int    `json:"holds,omitempty" doc:"how many files are found in it so far"`
}

type partialInput struct {
	Name  string   `query:"name" required:"true" doc:"the file waiting"`
	At    []string `query:"at,explode" doc:"the member in it to list, each the path of one in the one before"`
	Limit int      `query:"limit" default:"500" minimum:"1" maximum:"100000"`
}

type partialOutput struct{ Body PartialDir }

func (s *server) partial(_ context.Context, in *partialInput) (*partialOutput, error) {
	p, ok := s.p.PartialOf(in.Name)
	if !ok { // stored since, perhaps
		h, err := s.a.Store().Ref(in.Name)
		if err != nil {
			return nil, notFound(err)
		}
		if len(in.At) > 0 {
			return nil, huma.Error404NotFound("stored since: look for it in " + in.Name)
		}
		size, err := s.a.Size(h)
		return &partialOutput{PartialDir{ID: h.String(), Size: size, State: "stored", Members: []PartialMember{}}}, err
	}
	out := PartialDir{State: "waiting", Members: []PartialMember{}}
	if p == nil {
		if len(in.At) > 0 {
			return nil, huma.Error404NotFound("not being stored just now")
		}
		return &partialOutput{out}, nil
	}
	self, ms, ok := p.Members(in.At...)
	out.State, out.Path, out.Size, out.Found = "storing", self.Path, self.Size, len(ms)
	if !ok {
		if self.ID == (reassemble.Hash{}) {
			return nil, huma.Error404NotFound("no such file found in it yet")
		}
		out.State, out.ID = "stored", self.ID.String()
	}
	for _, m := range ms[:min(len(ms), in.Limit)] {
		pm := PartialMember{Path: m.Path, Size: m.Size, Holds: m.Holds}
		if m.ID != (reassemble.Hash{}) {
			pm.ID = m.ID.String()
		}
		out.Members = append(out.Members, pm)
	}
	return &partialOutput{out}, nil
}

func (s *server) pending(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	f, err := s.p.OpenPending(name)
	if errors.Is(err, fs.ErrNotExist) { // stored since it was listed
		h, err := s.a.Store().Ref(name)
		if errors.Is(err, reassemble.ErrNotFound) {
			http.Error(w, "no such file", http.StatusNotFound)
			return
		} else if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/api/objects/"+h.String()+"/content?download=true&name="+url.QueryEscape(name), http.StatusFound)
		return
	} else if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream") // saved, never shown: nothing in it runs
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(path.Base(name)))
	http.ServeContent(w, r, "", time.Time{}, f)
}
