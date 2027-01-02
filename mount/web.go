//go:build linux || darwin

package mount

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/browse"
)

//go:embed web.html
var webPage []byte

// serveWeb serves h, the page what, at addr until stop, which waits for requests under way.
func (d *drops) serveWeb(addr, what, risk string, h http.Handler) (stop func(), err error) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	var under sync.WaitGroup
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		under.Add(1)
		defer under.Done()
		h.ServeHTTP(w, r)
	})}
	go srv.Serve(l)
	d.logf("%s at http://%s/", what, l.Addr())
	if a, ok := l.Addr().(*net.TCPAddr); ok && !a.IP.IsLoopback() {
		d.logf("warning: whoever can reach %s can %s: there is no password", l.Addr(), risk)
	}
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if srv.Shutdown(ctx) != nil {
			srv.Close()
		}
		under.Wait()
	}, nil
}

// pages is what both servers have: page, the store's browser and API, its totals, and work to lend cores to.
func (d *drops) pages(ctx context.Context, page []byte, opts ...browse.Option) (mux *http.ServeMux, store http.Handler) {
	mux = http.NewServeMux()
	store = browse.Handler(d.a, opts...) // its page is at /, its API and their docs at paths of their own
	mux.Handle("GET /", store)
	mux.Handle("POST "+browse.BlobsPath, store) // a read, its list of blobs too long for a URL
	mux.HandleFunc("GET /browse", func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = "/"
		store.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
	})
	mux.HandleFunc("GET /api/stats", func(w http.ResponseWriter, _ *http.Request) {
		s, err := d.stats(ctx)
		reply(w, s, err)
	})
	// A differ may have work for the browsers looking on (spike/wasm/farm).
	if f, ok := d.a.Registry().Differ().(interface{ Web() http.Handler }); ok {
		h := f.Web()
		mux.Handle("GET /api/workers/", h)
		mux.Handle("POST /api/workers/", h)
	}
	return mux, store
}

// readOnly has no way to change anything (a lender's deltas are checked), and says nothing of the mount but how many files wait.
func (d *drops) readOnly(ctx context.Context) http.Handler {
	mux, store := d.pages(ctx, bytes.Replace(webPage, []byte(`data-page="admin"`), []byte(`data-page="readonly"`), 1))
	// A plan has recipes' params, and those of what was decrypted have the key.
	mux.HandleFunc("GET /api/objects/{id}/plan", func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		store.ServeHTTP(rec, r)
		var v any
		dec := json.NewDecoder(rec.Body)
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			http.Error(w, "no plan", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", rec.Header().Get("Content-Type"))
		w.WriteHeader(rec.Code)
		json.NewEncoder(w).Encode(without(v, "params"))
	})
	return mux
}

// without is v, decoded JSON, less every field named key.
func without(v any, key string) any {
	switch v := v.(type) {
	case map[string]any:
		delete(v, key)
		for _, x := range v {
			without(x, key)
		}
	case []any:
		for _, x := range v {
			without(x, key)
		}
	}
	return v
}

type webStats struct {
	Files     int     `json:"files"`
	FileBytes int64   `json:"fileBytes"`
	Stored    int64   `json:"stored"` // on disk
	Saved     float64 `json:"saved"`  // share of FileBytes
	Objects   int     `json:"objects"`
	Ops       []webOp `json:"ops"` // the most bytes first
	Waiting   int     `json:"waiting"`
}

type webOp struct {
	Op      string `json:"op"`
	Does    string `json:"does"` // "" if it does not say (reassemble.Describer)
	Objects int    `json:"objects"`
	Bytes   int64  `json:"bytes"`
}

// totals are the store's. What takes a walk of every recipe is kept for long; the files and the
// disk they take are read in moments.
type totals struct {
	walked kept[webStats]
	files  kept[webStats]
	sizes  map[reassemble.Hash]int64 // of the files, which files' reader alone uses
}

// kept is an answer given again for 20 times as long as it took to get.
type kept[T any] struct {
	get sync.Mutex // held by the one getting it

	mu   sync.Mutex
	v    *T
	at   time.Time
	took time.Duration
}

func (k *kept[T]) now(least time.Duration) (v *T, fresh bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.v, time.Since(k.at) < max(least, 20*k.took)
}

// or is the answer kept, for least or more, or f's; while another asks f, what was.
func (k *kept[T]) or(least time.Duration, f func() (T, error)) (T, error) {
	v, fresh := k.now(least)
	if fresh {
		return *v, nil
	}
	if v == nil {
		k.get.Lock()
	} else if !k.get.TryLock() {
		return *v, nil
	}
	defer k.get.Unlock()
	if v, fresh = k.now(least); fresh {
		return *v, nil
	}
	start := time.Now()
	got, err := f()
	if err != nil {
		return got, err
	}
	k.mu.Lock()
	k.v, k.at, k.took = &got, time.Now(), time.Since(start)
	k.mu.Unlock()
	return got, nil
}

func (d *drops) stats(ctx context.Context) (webStats, error) {
	s, err := d.totals.walked.or(10*time.Second, func() (webStats, error) { return d.walkStats(ctx) })
	if err != nil {
		return s, err
	}
	f, err := d.totals.files.or(0, func() (webStats, error) { return d.fileStats(ctx) })
	if err != nil {
		return s, err
	}
	s.Files, s.FileBytes = f.Files, f.FileBytes
	if f.Stored >= 0 {
		s.Stored = f.Stored
	}
	s.Saved = reassemble.Stats{RefBytes: s.FileBytes, Stored: s.Stored}.Saved()
	d.mu.RLock()
	s.Waiting = d.coming()
	d.mu.RUnlock()
	return s, nil
}

// fileStats is how many files there are, what the different ones come to, and what the store takes
// on disk, -1 if its running total is not whole.
func (d *drops) fileStats(ctx context.Context) (webStats, error) {
	var s webStats
	refs, err := d.st.Refs()
	if err != nil {
		return s, err
	}
	s.Files = len(refs)
	sizes := make(map[reassemble.Hash]int64, len(refs))
	for _, h := range refs {
		if _, ok := sizes[h]; ok {
			continue
		}
		n, ok := d.totals.sizes[h]
		if !ok {
			if err := ctx.Err(); err != nil {
				return s, err
			}
			if n, err = d.a.Size(h); err != nil {
				return s, err
			}
		}
		sizes[h] = n
		s.FileBytes += n
	}
	d.totals.sizes = sizes
	t, err := d.a.Totals()
	if s.Stored = t.Stored; t.Incomplete() {
		s.Stored = -1
	}
	return s, err
}

func (d *drops) walkStats(ctx context.Context) (webStats, error) {
	all, err := d.a.Stats(ctx)
	if err != nil {
		return webStats{}, err
	}
	s := webStats{Stored: all.Stored, Objects: all.Objects, Ops: []webOp{}}
	for op, o := range all.Recipes {
		s.Ops = append(s.Ops, webOp{op, d.a.Registry().Describe(op), o.Recipes, o.Bytes})
	}
	slices.SortFunc(s.Ops, func(a, b webOp) int { return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.Op, b.Op)) })
	return s, nil
}

// admin is the page that can change things.
func (d *drops) admin(ctx context.Context, dir string) http.Handler {
	mux, _ := d.pages(ctx, webPage, browse.WithPending(d))
	mux.HandleFunc("GET /api/mount", func(w http.ResponseWriter, _ *http.Request) {
		s, err := d.status(dir)
		reply(w, s, err)
	})
	mux.HandleFunc("GET /api/mount/chunks", func(w http.ResponseWriter, r *http.Request) { d.serveChunks(ctx, w, r) })
	mux.HandleFunc("GET /api/mount/packed", func(w http.ResponseWriter, r *http.Request) {
		b, err := d.packedAt(r)
		reply(w, b, err)
	})
	mux.HandleFunc("GET /api/mount/history", func(w http.ResponseWriter, _ *http.Request) {
		h, err := d.history()
		reply(w, h, err)
	})
	do := func(name string, fn func(in request) error) {
		mux.HandleFunc("POST /api/mount/"+name, func(w http.ResponseWriter, r *http.Request) {
			var in request
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			reply(w, struct{}{}, fn(in))
		})
	}
	do("pause", func(request) error { d.pause(true); return nil })
	do("resume", func(request) error { d.pause(false); return nil })
	do("pack", func(request) error { d.packAsked(true); return nil })
	do("pack/stop", func(request) error { d.packAsked(false); return nil })
	do("rescan", func(request) error { d.rescanAsked(true); return nil })
	do("rescan/stop", func(request) error { d.rescanAsked(false); return nil })
	do("gc", func(in request) error { return d.agedAsked(&d.gc, in.Older) })
	do("gc/stop", func(request) error { d.choreAsked(&d.gc, false); return nil })
	do("sweep", func(request) error { d.choreAsked(&d.sweep, true); return nil })
	do("sweep/stop", func(request) error { d.choreAsked(&d.sweep, false); return nil })
	do("purge", func(in request) error { return d.agedAsked(&d.purge, in.Older) })
	do("purge/stop", func(request) error { d.choreAsked(&d.purge, false); return nil })
	do("store", func(in request) error { return d.storeNow(in.Name) })
	do("restore", func(in request) error { return d.restore(ctx, in.Name, in.ID) })
	return mux
}

type request struct {
	Name, ID string
	Older    *float64 // seconds: gc's and purge's, in place of the retention
}

// guard keeps other sites' pages, and files of the store shown by the browser, from using the
// page's API as the person looking at them.
func guard(addr string, h http.Handler) http.Handler {
	own, _, _ := net.SplitHostPort(addr)
	names := []string{"localhost", own}
	if n, err := os.Hostname(); err == nil {
		names = append(names, n, n+".local")
	}
	h = http.NewCrossOriginProtection().Handler(h)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A site can point its own name here, and is then of the same origin: only names it
		// cannot have are answered.
		host := r.Host
		if n, _, err := net.SplitHostPort(host); err == nil {
			host = n
		}
		host = strings.Trim(host, "[]")
		if net.ParseIP(host) == nil && !slices.ContainsFunc(names, func(n string) bool { return n != "" && strings.EqualFold(n, host) }) {
			http.Error(w, "not a name of this host: "+host, http.StatusForbidden)
			return
		}
		csp := "frame-ancestors 'self'"
		if strings.HasPrefix(r.URL.Path, "/api/objects/") {
			csp += "; sandbox" // a stored HTML file runs no script, and is of no origin
		}
		w.Header().Set("Content-Security-Policy", csp)
		h.ServeHTTP(w, r)
	})
}

func reply(w http.ResponseWriter, v any, err error) {
	if err != nil {
		code := http.StatusInternalServerError
		switch {
		case errors.Is(err, reassemble.ErrNotFound):
			code = http.StatusNotFound
		case errors.Is(err, errRefused):
			code = http.StatusConflict
		}
		http.Error(w, err.Error(), code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

type webStatus struct {
	Store    string        `json:"store"`
	Dir      string        `json:"dir"`
	Prefix   string        `json:"prefix"`
	Paused   bool          `json:"paused"`
	Packing  bool          `json:"packing"`
	Joining  bool          `json:"joining"`
	Rescan   string        `json:"rescan"`   // running, due, or "" if not asked for
	GC       string        `json:"gc"`       // as Rescan
	Sweep    string        `json:"sweep"`    // as Rescan
	Purge    string        `json:"purge"`    // as Rescan
	PackOwed bool          `json:"packOwed"` // it will be packed, once all is quiet or as asked
	Unpacked bool          `json:"unpacked"`
	Waiting  int           `json:"waiting"`
	Files    []waitingFile `json:"files"` // the first of them to be stored
	Tasks    []webTask     `json:"tasks"`
	More     webRest       `json:"more"` // tasks not in Tasks
	Idle     webRest       `json:"idle"`
	Ended    []webTask     `json:"ended"`              // the last of Tasks, and their Parts, to end
	Counting *webTask      `json:"counting,omitempty"` // the walk for the totals, in none of the others
	Trash    int64         `json:"trash"`              // on disk
	TrashAge float64       `json:"trashAge"`           // seconds since the oldest of it was deleted
	Keep     float64       `json:"keep"`               // seconds what is deleted is kept
	Free     int64         `json:"free"`
	Total    int64         `json:"total"`
	Log      []event       `json:"log"` // newest first
}

type waitingFile struct {
	Name  string  `json:"name"`
	Size  int64   `json:"size"`
	State string  `json:"state"` // open, storing, checking, failed, waiting or ignored
	Due   float64 `json:"due"`   // seconds from now
	Error string  `json:"error,omitempty"`
}

type webTask struct {
	ID        uint64                `json:"id,omitempty"` // of a top one, webChunks.Row
	Op        string                `json:"op"`
	Object    string                `json:"object"`
	Unit      string                `json:"unit"`
	Done      int64                 `json:"done"`
	Total     int64                 `json:"total"`
	BlobsDone int64                 `json:"blobsDone,omitempty"`
	Blobs     int64                 `json:"blobs,omitempty"`
	Seconds   float64               `json:"seconds"`
	Expected  float64               `json:"expected"`            // seconds in all; 0: unknown
	Left      float64               `json:"left"`                // seconds; 0: unknown
	Waiting   bool                  `json:"waiting,omitempty"`   // for idle cores
	Elsewhere bool                  `json:"elsewhere,omitempty"` // waiting for what another does
	Step      *webTask              `json:"step,omitempty"`
	Finishing *reassemble.Finishing `json:"finishing,omitempty"`
	Checks    *reassemble.Checks    `json:"checks,omitempty"`
	Parts     []webTask             `json:"parts,omitempty"`
	More      webRest               `json:"more"` // parts not in Parts
	Idle      webRest               `json:"idle"` // and those with nothing to show for themselves yet
	Packed    *webPackTotals        `json:"packed,omitempty"`
}

// webPackTotals are a reassemble.PackTotals.
type webPackTotals struct {
	Deltas int   `json:"deltas"`
	Was    int64 `json:"was"`
	Now    int64 `json:"now"`
	Whole  int   `json:"whole"`
	Tried  int   `json:"tried"`
}

// webRest sums up tasks not listed.
type webRest struct {
	N     int   `json:"n"`
	Bytes int64 `json:"bytes"`
}

func (r *webRest) add(o reassemble.OpStatus) {
	r.N++
	if o.Unit == "bytes" {
		r.Bytes += o.Total
	}
}

const maxListed, maxTasks = 200, 8

// idleFor is how long a top task may have nothing to show and not be listed: one at it for longer is
// only between two steps.
const idleFor = 3 * time.Second

// webTasks lists the maxTasks of ops, the top ones or the parts of one, longest at it, and sums up the
// rest.
func webTasks(ops []reassemble.OpStatus, top bool) (ts []webTask, more, idle webRest) {
	ts = []webTask{}
	for _, o := range ops { // oldest first
		if len(o.Parts) == 1 && o.Object == "" && o.Parts[0].Op == "object" && o.Total > 0 && o.Parts[0].Total == o.Total {
			id, verb := o.ID, o.Op // a pass over one object: they are one row
			o = o.Parts[0]
			o.ID, o.Op = id, verb
		}
		switch {
		case o.Op == "aliases" && o.Done > 0 && o.Done >= o.Total && o.Step == nil: // caught up
			continue
		case o.Done == 0 && o.Step == nil && len(o.Parts) == 0 && (!top || o.Elapsed < idleFor || o.Op == "aliases"):
			if o.Op != "aliases" { // beside each ingest, waiting for what it finds
				idle.add(o)
			}
			continue
		case len(ts) == maxTasks:
			more.add(o)
			continue
		}
		t := webTask{ID: o.ID, Op: o.Op, Object: o.Object, Unit: o.Unit, Done: o.Done, Total: o.Total, BlobsDone: o.BlobsDone, Blobs: o.Blobs, Seconds: o.Elapsed.Seconds(),
			Expected: o.Expected.Seconds(), Left: o.ETA.Seconds(), Waiting: o.Waiting, Elsewhere: o.Elsewhere, Finishing: o.Finishing, Checks: o.Checks, Packed: (*webPackTotals)(o.Packed)}
		if s := o.Step; s != nil {
			t.Step = &webTask{Op: s.Kind, Object: s.Name, Unit: s.Unit, Done: s.Done, Total: s.Total, Seconds: s.Elapsed.Seconds(), Expected: s.Expected.Seconds()}
		}
		t.Parts, t.More, t.Idle = webTasks(o.Parts, false)
		ts = append(ts, t)
	}
	return ts, more, idle
}

// statsOp is the task of Archive.Stats: the page's own doing, and no work on the files.
const statsOp = "stats"

// splitCounting is ops without that walk, and it, nil if none is under way.
func splitCounting(ops []reassemble.OpStatus) (rest []reassemble.OpStatus, counting *webTask) {
	for _, o := range ops {
		if o.Op == statsOp {
			counting = &webTask{Op: o.Op, Object: o.Object, Unit: o.Unit, Done: o.Done, Total: o.Total, Seconds: o.Elapsed.Seconds()}
		} else {
			rest = append(rest, o)
		}
	}
	return rest, counting
}

func (d *drops) status(dir string) (webStatus, error) {
	s := webStatus{Store: d.st.Dir(), Dir: dir, Prefix: d.o.Prefix, Files: []waitingFile{}}
	trash, err := d.st.TrashTotals()
	if err != nil {
		return s, err
	}
	s.Trash = trash.Stored
	if !trash.Oldest.IsZero() {
		s.TrashAge = time.Since(trash.Oldest).Seconds()
	}
	keep, err := d.st.Retention()
	if err != nil {
		return s, err
	}
	s.Keep = keep.Seconds()
	if s.Free, s.Total, err = d.st.DiskSpace(); err != nil {
		return s, err
	}
	ops, counting := splitCounting(d.a.Ops())
	s.Counting = counting
	s.Tasks, s.More, s.Idle = webTasks(ops, true)
	s.Ended = []webTask{}
	for _, t := range d.a.Ended() {
		if t.Kind == statsOp {
			continue
		}
		s.Ended = append(s.Ended, webTask{ID: t.ID, Op: t.Kind, Object: t.Name, Unit: t.Unit, Done: t.Done, Total: t.Total, Seconds: t.Elapsed.Seconds(), Packed: (*webPackTotals)(t.Packed)})
	}
	d.logMu.Lock()
	s.Log = append([]event{}, d.log...)
	d.logMu.Unlock()
	slices.Reverse(s.Log)

	d.mu.RLock()
	defer d.mu.RUnlock()
	s.Paused, s.Packing, s.Joining, s.Unpacked = d.paused, d.packing != nil, d.joining != nil, d.unpacked
	s.PackOwed = d.packNow || d.unpacked && d.o.Pack > 0
	if d.rescanning != nil {
		s.Rescan = "running"
	} else if d.rescan {
		s.Rescan = "due"
	}
	s.GC, s.Sweep, s.Purge = d.gc.state(), d.sweep.state(), d.purge.state()
	s.Waiting = len(d.waiting)
	all := make([]*drop, 0, len(d.waiting))
	for _, w := range d.waiting {
		all = append(all, w)
	}
	last := func(w *drop) int { // those ignored are no news
		if d.state(w) == "ignored" {
			return 1
		}
		return 0
	}
	slices.SortFunc(all, func(a, b *drop) int {
		return cmp.Or(last(a)-last(b), a.due.Compare(b.due), cmp.Compare(a.name, b.name))
	})
	for _, w := range all[:min(len(all), maxListed)] {
		f := waitingFile{Name: w.name, State: d.state(w), Due: max(0, time.Until(w.due).Seconds())}
		if fi, err := os.Lstat(d.file(w.name)); err == nil {
			f.Size = fi.Size()
		}
		if f.State == "failed" {
			f.Error = w.err.Error()
		}
		s.Files = append(s.Files, f)
	}
	return s, nil
}

// state is w's, as waitingFile and browse.PendingFile have it. d.mu is held.
func (d *drops) state(w *drop) string {
	switch {
	case w.writers > 0 && (w.asked || !d.ignores(w.name)):
		return "open"
	case w.checking:
		return "checking"
	case w.cancel != nil:
		return "storing"
	case w.err != nil:
		return "failed"
	case !w.asked && d.ignores(w.name):
		return "ignored"
	}
	return "waiting"
}

func (d *drops) PendingChildren(prefix string) (dirs []string, files []browse.PendingFile) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	seen := map[string]bool{}
	for name, w := range d.waiting {
		rest, ok := strings.CutPrefix(name, prefix)
		if !ok {
			continue
		}
		if el, _, isDir := strings.Cut(rest, "/"); isDir {
			if !seen[el] {
				seen[el] = true
				dirs = append(dirs, el)
			}
			continue
		}
		f := browse.PendingFile{Name: name, State: d.state(w)}
		if fi, err := os.Lstat(d.file(name)); err == nil {
			f.Size = fi.Size()
		}
		files = append(files, f)
	}
	return dirs, files
}

// OpenPending opens only what is waiting: a name from outside is no path into the spool, or out of it.
func (d *drops) OpenPending(name string) (*os.File, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.waiting[name] == nil {
		return nil, fs.ErrNotExist
	}
	return os.Open(d.file(name))
}

func (d *drops) PartialOf(name string) (_ *reassemble.Partial, ok bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	w := d.waiting[name]
	if w == nil {
		return nil, false
	}
	return w.partial, true
}

// pause has no more ingests started, and stops a pack, join or rescan, until it is undone or the mount ends.
func (d *drops) pause(on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.paused == on {
		return
	}
	d.paused = on
	if on {
		d.yield()
	}
	d.logf("%s from the web page", map[bool]string{true: "paused", false: "resumed"}[on])
	d.wake()
	kick(d.packKick)
}

// packAsked starts a pack once no ingest runs, or stops one, to be tried again when it would be.
func (d *drops) packAsked(on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.packNow = on
	if !on {
		d.changed = time.Now()
		if d.packing != nil {
			d.packing()
		}
	}
	kick(d.packKick)
}

// rescanAsked has what is stored offered to the analyzers that have not tried it, as they are
// now, once no ingest runs, or stops that. A pack under way gives way, and goes on after.
func (d *drops) rescanAsked(on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.rescan == on {
		return
	}
	d.rescan, d.rescanCut = on, false
	d.yield()
	kick(d.packKick)
}

// choreAsked starts c once no ingest runs, or stops it. A pack, rescan or join under way gives
// way, and goes on after.
func (d *drops) choreAsked(c *chore, on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c.asked == on {
		return
	}
	c.asked, c.cut = on, false
	if on || c.stop != nil {
		d.yield()
	}
	kick(d.packKick)
}

// agedAsked starts c, a gc or purge, of what was deleted older seconds ago, or if nil the retention.
func (d *drops) agedAsked(c *chore, older *float64) error {
	var o *time.Duration
	if older != nil {
		if *older < 0 || *older > math.MaxInt64/1e9 {
			return fmt.Errorf("%w: older than %g seconds", errRefused, *older)
		}
		v := time.Duration(*older * float64(time.Second))
		o = &v
	}
	d.mu.Lock()
	if c.asked {
		d.mu.Unlock()
		return fmt.Errorf("%w: a %s is under way or due", errRefused, c.name)
	}
	c.older = o
	d.mu.Unlock()
	d.choreAsked(c, true)
	return nil
}

var errRefused = errors.New("refused")

// storeNow has a waiting file stored without waiting for it to settle, or to be tried again.
func (d *drops) storeNow(name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	w := d.waiting[name]
	switch {
	case w == nil:
		return fmt.Errorf("%w: %s is not waiting", reassemble.ErrNotFound, name)
	case w.writers > 0:
		return fmt.Errorf("%w: %s is open for writing", errRefused, name)
	}
	w.due, w.asked = time.Now(), true
	d.wake()
	return nil
}

type change struct {
	Name string    `json:"name"`
	ID   string    `json:"id"` // what it named
	Now  string    `json:"now,omitempty"`
	At   time.Time `json:"at"`
	Kept bool      `json:"kept"` // within the retention: purge has not had it
}

// history is the last versions replaced or deleted of the files mounted, newest first, each once.
func (d *drops) history() ([]change, error) {
	log, err := d.st.RefLog()
	if err != nil {
		return nil, err
	}
	out := []change{}
	seen := map[[2]string]bool{}
	for _, c := range slices.Backward(log) {
		k := [2]string{c.Name, c.Old.String()}
		if len(out) == maxListed {
			break
		}
		if seen[k] || d.o.Prefix != "" && !strings.HasPrefix(c.Name, d.o.Prefix+"/") {
			continue
		}
		seen[k] = true
		h, ok, err := d.ref(c.Name)
		if err != nil {
			return nil, err
		}
		if ok && h == c.Old {
			continue
		}
		e := change{Name: c.Name, ID: c.Old.String(), At: c.At, Kept: c.Kept}
		if ok {
			e.Now = h.String()
		}
		out = append(out, e)
	}
	return out, nil
}

// restore has name be id again, from trash if it is there.
func (d *drops) restore(ctx context.Context, name, id string) error {
	h, err := reassemble.ParseHash(id)
	if err != nil {
		return fmt.Errorf("%w: %w", errRefused, err)
	}
	// Only what the name was: the page is not for naming objects at will.
	log, err := d.history()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(log, func(c change) bool { return c.Name == name && c.ID == id }) {
		return fmt.Errorf("%w: %s was not %s", reassemble.ErrNotFound, name, id)
	}
	// Until it has a ref, a gc could take it.
	if err := d.st.Pin("mount-restore", []reassemble.Hash{h}, time.Now().Add(10*time.Minute)); err != nil {
		return err
	}
	if ok, err := d.a.Exists(h); err != nil {
		return err
	} else if !ok {
		rep, err := d.a.Restore(ctx, []reassemble.Hash{h})
		if err != nil {
			return err
		}
		if len(rep.Lost) > 0 {
			return fmt.Errorf("%w: %s is past bringing back whole", reassemble.ErrNotFound, name)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.waiting[name] != nil {
		return fmt.Errorf("%w: a newer %s is waiting to be stored", errRefused, name)
	}
	if s, err := d.stat(name); err == nil && s.dir {
		return fmt.Errorf("%w: %s is a directory now", errRefused, name)
	} else if err != nil && err != syscall.ENOENT {
		return err
	}
	if err := d.st.SetRef(name, h); err != nil {
		return err
	}
	d.record(event{ID: id, Name: name, Text: name + "  brought back from the web page"})
	return nil
}
