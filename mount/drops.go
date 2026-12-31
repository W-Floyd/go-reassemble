//go:build linux || darwin

package mount

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// drops is the store's refs as a tree that can be written to. A file is its spooled copy if it
// has one, else its ref's object; every name here is a full ref name. A ref under a spooled copy
// is the version before it, kept until the copy is stored. Directories, which refs only imply,
// are real ones in the spool, so an empty one lasts.
type drops struct {
	st    *fsstore.Store
	a     *reassemble.Archive
	o     Options
	spool string // STORE/mount/files
	tmp   string // STORE/mount/tmp, for copies being made of stored files
	lock  *os.File

	mu      sync.RWMutex // guards all below, the spool's tree, and the refs as mount moves them
	waiting map[string]*drop
	attrs   map[string]attr
	kick    chan struct{}

	changed  time.Time     // when a file last was, or an ingest ended
	running  int           // files being stored, until they are checked
	used     time.Duration // the CPU time that had been used at usedAt, for spare
	usedAt   time.Time
	unpacked bool // files were stored since the last whole pack; so says unpackedFile, across mounts
	packing  context.CancelFunc
	packNow  bool // asked for
	paused   bool // nothing is ingested, joined, packed or rescanned
	packKick chan struct{}

	rescan     bool // asked for, and not done
	rescanCut  bool // an ingest stopped it: it goes on once all is quiet
	rescanning context.CancelFunc

	gc, sweep, purge chore

	unjoined bool // files were stored since parts were last looked for (Archive.JoinParts)
	joining  context.CancelFunc

	totals totals

	logMu sync.Mutex
	log   []event // the last maxLog, oldest first
}

// chore is work done only when asked for from the web page.
type chore struct {
	name  string
	do    func(ctx context.Context, older *time.Duration) error // and log what it did
	older *time.Duration                                        // GCOptions.Older or PurgeOptions.Older, as asked for
	asked bool                                                  // and not done
	cut   bool                                                  // an ingest stopped it: it starts again once all is quiet
	stop  context.CancelFunc
}

func (d *drops) chores() []*chore { return []*chore{&d.gc, &d.sweep, &d.purge} }

// state is "running", "due", or "" if not asked for.
func (c *chore) state() string {
	switch {
	case c.stop != nil:
		return "running"
	case c.asked:
		return "due"
	}
	return ""
}

// event is a line of the log; ID and Name are of the file it says was stored.
type event struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
	ID   string    `json:"id,omitempty"`
	Name string    `json:"name,omitempty"`
}

const maxLog = 200

func (d *drops) record(e event) {
	e.Time = time.Now()
	d.logMu.Lock()
	d.log = append(d.log, e)
	d.log = d.log[max(0, len(d.log)-maxLog):]
	d.logMu.Unlock()
	d.o.Logf("%s", strings.TrimSpace(e.ID+"  "+e.Text))
}

func (d *drops) logf(format string, args ...any) { d.record(event{Text: fmt.Sprintf(format, args...)}) }

func (d *drops) unpackedFile() string { return filepath.Join(d.st.Dir(), "mount", "unpacked") }

// drop is a spooled file.
type drop struct {
	name     string // "" once deleted
	writers  int
	gen      int       // moves when its bytes may have
	due      time.Time // when to store it
	fails    int
	err      error               // of the last try, if it failed
	cancel   context.CancelFunc  // of the ingest under way, else nil
	partial  *reassemble.Partial // what that ingest has so far
	checking bool                // ingested, not yet checked
	asked    bool                // to be stored even if ignored
}

// attr is what a ref does not keep of a file. It is a note in the store, and holds only while
// Name still names ID.
type attr struct {
	Name  string
	ID    string
	Mtime int64 // Unix nanoseconds
	Mode  uint32
}

const attrNote = "mount"

func (t attr) note() string { b, _ := json.Marshal(t); return string(b) }

func openDrops(st *fsstore.Store, a *reassemble.Archive, o Options) (_ *drops, err error) {
	dir := filepath.Join(st.Dir(), "mount")
	d := &drops{st: st, a: a, o: o, spool: filepath.Join(dir, "files"), tmp: filepath.Join(dir, "tmp"),
		waiting: map[string]*drop{}, attrs: map[string]attr{}, kick: make(chan struct{}, 1), changed: time.Now(), packKick: make(chan struct{}, 1)}
	if err := os.MkdirAll(filepath.Join(d.spool, filepath.FromSlash(o.Prefix)), 0o755); err != nil {
		return nil, err
	}
	d.gc, d.sweep, d.purge = chore{name: "gc", do: d.collect}, chore{name: "sweep", do: d.sweepLeft}, chore{name: "purge", do: d.purgeTrash}
	if d.o.spare == nil {
		d.o.spare = d.spare
	}
	if d.lock, err = os.OpenFile(filepath.Join(dir, "lock"), os.O_RDWR|os.O_CREATE, 0o644); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			d.lock.Close()
		}
	}()
	if err := syscall.Flock(int(d.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, fmt.Errorf("the store is mounted already: %w", err)
	}
	if err := os.RemoveAll(d.tmp); err != nil {
		return nil, err
	}
	if err := os.Mkdir(d.tmp, 0o755); err != nil {
		return nil, err
	}
	if _, err := os.Stat(d.unpackedFile()); err == nil {
		d.unpacked, d.unjoined = true, true // joined before packed: it may not have got to either
	}
	notes, err := st.Note(attrNote)
	if err != nil {
		return nil, err
	}
	for _, n := range notes {
		var t attr
		if json.Unmarshal([]byte(n), &t) == nil {
			d.attrs[t.Name] = t
		}
	}
	return d, filepath.WalkDir(d.spool, func(p string, e fs.DirEntry, err error) error {
		if err != nil || !e.Type().IsRegular() {
			return err
		}
		rel, err := filepath.Rel(d.spool, p)
		name := filepath.ToSlash(rel)
		d.waiting[name] = &drop{name: name, due: time.Now().Add(o.Settle)}
		return err
	})
}

func (d *drops) file(name string) string { return filepath.Join(d.spool, filepath.FromSlash(name)) }

func kick(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func (d *drops) wake() { kick(d.kick) }

// ignores is whether a file so named is left alone.
func (d *drops) ignores(name string) bool {
	return slices.ContainsFunc(d.o.Ignore, func(p string) bool { ok, _ := path.Match(p, path.Base(name)); return ok })
}

// coming is how many files are to be stored. d.mu is held.
func (d *drops) coming() (n int) {
	for _, w := range d.waiting {
		if d.state(w) != "ignored" {
			n++
		}
	}
	return n
}

// touch says w's bytes may have changed: an ingest of them stops. d.mu is held.
func (d *drops) touch(w *drop) {
	w.gen++
	w.fails, w.err, w.asked = 0, nil, false
	now := time.Now()
	if !d.ignores(w.name) {
		d.changed = now
	}
	w.due = now.Add(d.o.Settle)
	if w.cancel != nil {
		w.cancel()
	}
	d.wake()
}

// forget drops w's name: its file is deleted or replaced. d.mu is held.
func (d *drops) forget(w *drop) {
	d.touch(w)
	delete(d.waiting, w.name)
	w.name = ""
}

// ref is Store.Ref, ok false if there is none.
func (d *drops) ref(name string) (h reassemble.Hash, ok bool, err error) {
	h, err = d.st.Ref(name)
	if errors.Is(err, reassemble.ErrNotFound) {
		return h, false, nil
	}
	return h, err == nil, err
}

// isDir reports whether name is a directory, making the spool's if only refs say so. d.mu is
// held, if only for reading: making one is idempotent.
func (d *drops) isDir(name string) (bool, error) {
	if fi, err := os.Lstat(d.file(name)); err == nil {
		return fi.IsDir(), nil
	}
	dirs, refs, err := d.st.RefChildren(name + "/")
	if err != nil || len(dirs)+len(refs) == 0 {
		return false, err
	}
	return true, os.MkdirAll(d.file(name), 0o755)
}

type stat struct {
	dir   bool
	size  int64
	mode  uint32
	mtime time.Time
	id    *reassemble.Hash // nil: not stored yet
}

// stat describes name; d.mu is held.
func (d *drops) stat(name string) (stat, error) {
	if d.waiting[name] == nil {
		dir, err := d.isDir(name)
		if err != nil {
			return stat{}, err
		}
		if !dir {
			h, ok, err := d.ref(name)
			if err != nil {
				return stat{}, err
			} else if !ok {
				return stat{}, syscall.ENOENT
			}
			s := stat{mode: 0o644, id: &h}
			if t, ok := d.attrs[name]; ok && t.ID == h.String() {
				s.mode, s.mtime = t.Mode, time.Unix(0, t.Mtime)
			}
			s.size, err = d.a.Size(h)
			return s, err
		}
	}
	fi, err := os.Lstat(d.file(name))
	if err != nil {
		return stat{}, err
	}
	return stat{dir: fi.IsDir(), size: fi.Size(), mode: uint32(fi.Mode().Perm()), mtime: fi.ModTime()}, nil
}

type entry struct {
	name string
	dir  bool
}

func (d *drops) list(name string) ([]entry, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	pre := name + "/"
	if name == "" {
		pre = ""
	}
	dirs, refs, err := d.st.RefChildren(pre)
	if err != nil {
		return nil, err
	}
	is := map[string]bool{}
	for r := range refs {
		is[path.Base(r)] = false
	}
	for _, s := range dirs {
		is[s] = true
	}
	es, err := os.ReadDir(d.file(name))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range es {
		is[e.Name()] = e.IsDir()
	}
	out := make([]entry, 0, len(is))
	for n, dir := range is {
		out = append(out, entry{n, dir})
	}
	slices.SortFunc(out, func(a, b entry) int { return cmp.Compare(a.name, b.name) })
	return out, nil
}

// spooled returns name's drop, copying it out of the store if it is only there, or, empty,
// making it a file of no bytes. d.mu is held, but let go while copying.
func (d *drops) spooled(ctx context.Context, name string, empty bool) (*drop, error) {
	for {
		if w := d.waiting[name]; w != nil {
			if empty {
				d.touch(w)
				return w, os.Truncate(d.file(name), 0)
			}
			return w, nil
		}
		s, err := d.stat(name)
		if err != nil {
			return nil, err
		}
		if s.dir {
			return nil, syscall.EISDIR
		}
		f, err := os.CreateTemp(d.tmp, "")
		if err != nil {
			return nil, err
		}
		if !empty {
			d.mu.Unlock()
			err = d.a.Build(ctx, *s.id, f)
			d.mu.Lock()
		}
		if err == nil {
			err = f.Chmod(fs.FileMode(s.mode))
		}
		if err = errors.Join(err, f.Close()); err == nil && !empty {
			err = os.Chtimes(f.Name(), s.mtime, s.mtime)
		}
		if err != nil {
			os.Remove(f.Name())
			return nil, err
		}
		// Written, moved or deleted by another meanwhile: look again.
		if h, ok, err := d.ref(name); err != nil || !ok || h != *s.id || d.waiting[name] != nil {
			os.Remove(f.Name())
			if err != nil {
				return nil, err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(d.file(name)), 0o755); err != nil {
			return nil, err
		}
		if err := os.Rename(f.Name(), d.file(name)); err != nil {
			return nil, err
		}
		w := &drop{name: name}
		d.waiting[name] = w
		d.touch(w)
		return w, nil
	}
}

// create makes name, open for writing. The caller knows it is not there.
func (d *drops) create(name string, excl bool, mode uint32) (*handle, error) {
	if err := reassemble.ValidRefName(name); err != nil {
		return nil, syscall.EINVAL
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if s, err := d.stat(name); err == nil { // made behind the kernel's back
		if excl {
			return nil, syscall.EEXIST
		} else if s.dir {
			return nil, syscall.EISDIR
		}
		w, err := d.spooled(context.Background(), name, false)
		if err != nil {
			return nil, err
		}
		return d.openDrop(w)
	} else if err != syscall.ENOENT {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(d.file(name)), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(d.file(name), os.O_RDWR|os.O_CREATE|os.O_EXCL, fs.FileMode(mode).Perm())
	if err != nil {
		return nil, err
	}
	w := &drop{name: name, writers: 1}
	d.waiting[name] = w
	return &handle{d: d, w: w, f: f}, nil
}

// openDrop opens w for writing; d.mu is held.
func (d *drops) openDrop(w *drop) (*handle, error) {
	f, err := os.OpenFile(d.file(w.name), os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	w.writers++
	d.touch(w)
	return &handle{d: d, w: w, f: f}, nil
}

func (d *drops) open(ctx context.Context, name string, write, trunc bool) (*handle, error) {
	if write || trunc {
		d.mu.Lock()
		defer d.mu.Unlock()
		w, err := d.spooled(ctx, name, trunc)
		if err != nil {
			return nil, err
		}
		return d.openDrop(w)
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.waiting[name] != nil {
		f, err := os.Open(d.file(name))
		return &handle{d: d, f: f}, err
	}
	h, ok, err := d.ref(name)
	if err != nil {
		return nil, err
	} else if !ok {
		return nil, syscall.ENOENT
	}
	f, err := d.a.OpenFile(context.Background(), h, name)
	return &handle{d: d, stored: f}, err
}

// setattr changes what is not nil.
func (d *drops) setattr(ctx context.Context, name string, size *int64, mode *uint32, mtime *time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	s, err := d.stat(name)
	if err != nil {
		return err
	}
	if size != nil && *size != s.size {
		w, err := d.spooled(ctx, name, *size == 0)
		if err != nil {
			return err
		}
		d.touch(w)
		if err := os.Truncate(d.file(name), *size); err != nil {
			return err
		}
		s.id = nil
	}
	if s.id != nil {
		t := attr{name, s.id.String(), s.mtime.UnixNano(), s.mode}
		if mode != nil {
			t.Mode = *mode
		}
		if mtime != nil {
			t.Mtime = mtime.UnixNano()
		}
		return d.move(func(st reassemble.Store) error { return nil }, "", &t)
	}
	// An ingest under way takes a new time for a write, and may have recorded the old ones.
	if w := d.waiting[name]; w != nil && w.cancel != nil {
		d.touch(w)
	}
	if mode != nil {
		if err := os.Chmod(d.file(name), fs.FileMode(*mode)); err != nil {
			return err
		}
	}
	if mtime != nil {
		return os.Chtimes(d.file(name), *mtime, *mtime)
	}
	return nil
}

// move commits fn's changes to refs together with those to the attributes of files: gone's are
// dropped, and each of now's replace what its name had. d.mu is held.
func (d *drops) move(fn func(st reassemble.Store) error, gone string, now ...*attr) error {
	err := d.st.BatchScope(func(st reassemble.Store) error {
		if err := fn(st); err != nil {
			return err
		}
		if t, ok := d.attrs[gone]; ok {
			if err := st.DeleteNote(attrNote, t.note()); err != nil {
				return err
			}
		}
		for _, t := range now {
			if old, ok := d.attrs[t.Name]; ok {
				if err := st.DeleteNote(attrNote, old.note()); err != nil {
					return err
				}
			}
			if err := st.AddNote(attrNote, []string{t.note()}); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		delete(d.attrs, gone)
		for _, t := range now {
			d.attrs[t.Name] = *t
		}
	}
	return err
}

func (d *drops) mkdir(name string, mode uint32) error {
	if reassemble.ValidRefName(name) != nil {
		return syscall.EINVAL
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := d.stat(name); err == nil {
		return syscall.EEXIST
	} else if err != syscall.ENOENT {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(d.file(name)), 0o755); err != nil {
		return err
	}
	return os.Mkdir(d.file(name), fs.FileMode(mode).Perm()|0o700)
}

// refless reports ENOTEMPTY if there are refs under name.
func (d *drops) refless(name string) error {
	dirs, refs, err := d.st.RefChildren(name + "/")
	if err == nil && len(dirs)+len(refs) > 0 {
		return syscall.ENOTEMPTY
	}
	return err
}

func (d *drops) rmdir(name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.refless(name); err != nil {
		return err
	}
	return syscall.Rmdir(d.file(name)) // not os.Remove, which would take a file too
}

func (d *drops) unlink(name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	w := d.waiting[name]
	_, ok, err := d.ref(name)
	if err != nil {
		return err
	} else if !ok && w == nil {
		return syscall.ENOENT
	}
	// The ref first: cut short, the file is there still, not back as it was a version ago.
	if ok {
		if err := d.move(func(st reassemble.Store) error { return st.DeleteRef(name) }, name); err != nil {
			return err
		}
	}
	if w == nil {
		return nil
	}
	d.forget(w)
	return os.Remove(d.file(name))
}

func (d *drops) rename(from, to string, noReplace bool) error {
	if reassemble.ValidRefName(to) != nil {
		return syscall.EINVAL
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	s, err := d.stat(from)
	if err != nil {
		return err
	}
	t, err := d.stat(to)
	switch {
	case err == syscall.ENOENT:
	case err != nil:
		return err
	case noReplace:
		return syscall.EEXIST
	case t.dir && !s.dir:
		return syscall.EISDIR
	case !t.dir && s.dir:
		return syscall.ENOTDIR
	}
	if from == to {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(d.file(to)), 0o755); err != nil {
		return err
	}
	if s.dir {
		return d.renameDir(from, to)
	}
	w, over := d.waiting[from], d.waiting[to]
	if w == nil && over != nil {
		// Before the ref moves: cut short after, the copy would be stored over it.
		d.forget(over)
		if err := os.Remove(d.file(to)); err != nil {
			return err
		}
	}
	h, ok, err := d.ref(from)
	if err != nil {
		return err
	}
	if ok {
		var now []*attr
		if at, ok := d.attrs[from]; ok {
			at.Name = to
			now = append(now, &at)
		}
		err := d.move(func(st reassemble.Store) error {
			return errors.Join(st.SetRef(to, h), st.DeleteRef(from))
		}, from, now...)
		if err != nil {
			return err
		}
	}
	if w == nil {
		return nil
	}
	if err := os.Rename(d.file(from), d.file(to)); err != nil {
		return err
	}
	if over != nil {
		d.forget(over)
	}
	delete(d.waiting, from)
	w.name = to
	d.waiting[to] = w
	if d.ignores(from) != d.ignores(to) { // a download done, say
		d.touch(w)
	}
	return nil
}

func (d *drops) renameDir(from, to string) error {
	if err := d.refless(to); err != nil {
		return err
	}
	if es, err := os.ReadDir(d.file(to)); err == nil && len(es) > 0 {
		return syscall.ENOTEMPTY
	}
	refs, err := d.st.RefsWithPrefix(from + "/")
	if err != nil {
		return err
	}
	var now []*attr
	err = d.st.BatchScope(func(st reassemble.Store) error {
		for name, h := range refs {
			next := to + strings.TrimPrefix(name, from)
			if err := errors.Join(st.SetRef(next, h), st.DeleteRef(name)); err != nil {
				return err
			}
			if at, ok := d.attrs[name]; ok {
				if err := st.DeleteNote(attrNote, at.note()); err != nil {
					return err
				}
				at.Name = next
				if err := st.AddNote(attrNote, []string{at.note()}); err != nil {
					return err
				}
				now = append(now, &at)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for name := range refs {
		delete(d.attrs, name)
	}
	for _, at := range now {
		d.attrs[at.Name] = *at
	}
	// Not os.Rename, which refuses to replace a directory, even an empty one.
	if err := unix.Rename(d.file(from), d.file(to)); err != nil {
		return err
	}
	var moved []*drop
	for name, w := range d.waiting {
		if strings.HasPrefix(name, from+"/") {
			moved = append(moved, w)
			delete(d.waiting, name)
		}
	}
	for _, w := range moved {
		w.name = to + strings.TrimPrefix(w.name, from)
		d.waiting[w.name] = w
	}
	return nil
}

// work stores drops as they fall due, until ctx is done.
func (d *drops) work(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { d.packs(ctx) })
	slots := make(chan struct{}, d.o.Ingests)
	for {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		for {
			run, wait := d.next(ctx)
			if run != nil {
				wg.Go(func() {
					run()
					<-slots
					d.wake()
				})
				break
			}
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-d.kick:
				t.Stop()
			case <-t.C:
			}
		}
	}
}

// next claims the drop longest due, or says how long until one is.
func (d *drops) next(ctx context.Context) (run func(), wait time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.paused {
		return nil, time.Hour
	}
	var w *drop
	for _, x := range d.waiting {
		if x.writers == 0 && x.cancel == nil && (x.asked || !d.ignores(x.name)) && (w == nil || x.due.Before(w.due)) {
			w = x
		}
	}
	if w == nil {
		return nil, time.Hour
	}
	if wait := time.Until(w.due); wait > 0 {
		return nil, wait
	}
	if d.running > 0 {
		if ok, wait := d.o.spare(); !ok {
			return nil, wait
		}
	}
	d.used, _, _ = reassemble.CPU()
	d.usedAt = time.Now()
	gen, name := w.gen, w.name
	ctx, w.cancel = context.WithCancel(ctx)
	ctx, w.partial = reassemble.TrackPartial(ctx)
	d.running++
	d.yield()
	return func() {
		start := time.Now()
		id, size, err := d.store(ctx, w, gen, name)
		d.mu.Lock()
		defer d.mu.Unlock()
		stopped := ctx.Err() != nil
		w.cancel()
		w.cancel, w.partial = nil, nil
		w.checking = false
		d.running--
		kick(d.packKick)
		d.changed = time.Now()
		switch {
		case err == nil:
			d.record(event{ID: id.String(), Name: name, Text: fmt.Sprintf("%s  %s in %s", name, sizeText(size), time.Since(start).Round(time.Millisecond))})
		case w.gen != gen || stopped: // touch set when it is due, or the mount is ending
		default:
			w.fails++
			w.err = err
			retry := min(10*time.Minute, max(d.o.Settle, time.Second)<<min(w.fails, 10))
			w.due = time.Now().Add(retry)
			d.logf("%s: %v (kept in %s; trying again in %s)", w.name, err, d.file(w.name), retry)
		}
	}, 0
}

// Another file is begun beside those being worked on once fewer than spareShare of the cores have been
// in use for spareFor, with no long check that something can be rebuilt (CheckedAt): so that the first
// is done as soon as it can be, and no core is idle for it.
const spareFor, spareShare = 10 * time.Second, .75

// spare is whether the files being worked on leave cores idle, or how long until that is known.
// d.mu is held.
func (d *drops) spare() (bool, time.Duration) {
	used, cores, ok := reassemble.CPU()
	if !ok {
		return true, 0
	}
	return d.spareAt(time.Now(), used, cores, d.a.CheckedAt())
}

// spareAt is spare, used and checked (CheckedAt) being as they are now.
func (d *drops) spareAt(now time.Time, used time.Duration, cores int, checked time.Time) (bool, time.Duration) {
	if checked.After(d.usedAt) { // another would only wait to make its own check
		d.used, d.usedAt = used, now
		return false, spareFor
	}
	over := now.Sub(d.usedAt)
	if over < spareFor {
		return false, spareFor - over
	}
	busy := (used - d.used).Seconds() / over.Seconds()
	d.used, d.usedAt = used, now
	return busy < spareShare*float64(cores), spareFor
}

// store ingests w's copy, and once it is checked sets its ref and deletes it, unless
// w is touched first.
func (d *drops) store(ctx context.Context, w *drop, gen int, name string) (id reassemble.Hash, size int64, err error) {
	f, err := os.Open(d.file(name))
	if err != nil {
		return id, 0, err // renamed since: tried again
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return id, 0, err
	}
	job := d.a.StartStages(ctx, "storing", path.Base(name), fi.Size())
	dg, proven, err := d.a.IngestDeferred(job.In(0), f, reassemble.Hint{Path: path.Base(name)})
	job.End(err)
	if err != nil {
		proven()
		return id, 0, err
	}
	d.mu.Lock()
	w.checking = true
	d.mu.Unlock()
	defer d.a.FinishFirst()()
	if err := proven(); err != nil {
		return id, 0, err
	}
	if !d.o.SkipVerify {
		if err := d.verify(ctx, dg, name); err != nil {
			return id, 0, err
		}
	}
	if err := d.name(w, gen, dg.ID); err != nil {
		return id, 0, err
	}
	// A commit is only sure to outlast a power loss once the log is synced, and the copy is
	// the only other one.
	if err := syncLog(d.st.Dir()); err != nil {
		return id, 0, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if w.gen != gen {
		return id, 0, context.Canceled
	}
	if err := os.Remove(d.file(w.name)); err != nil {
		return id, 0, err
	}
	delete(d.waiting, w.name)
	return dg.ID, dg.Size, nil
}

// verify checks that what name's copy was stored as rebuilds, building only what no ingest has proven.
func (d *drops) verify(ctx context.Context, dg reassemble.Digests, name string) (err error) {
	job := d.a.StartStages(ctx, "verifying", path.Base(name), dg.Size)
	defer func() { job.End(err) }()
	if _, err := d.a.VerifyIngested(job.In(0), dg.ID); err != nil {
		return fmt.Errorf("does not rebuild: %w", err)
	}
	return nil
}

// name sets w's ref to h, with the attributes of its copy.
func (d *drops) name(w *drop, gen int, h reassemble.Hash) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if w.gen != gen {
		return context.Canceled
	}
	fi, err := os.Lstat(d.file(w.name))
	if err != nil {
		return err
	}
	if err := d.owePack(); err != nil {
		return err
	}
	d.unjoined = true
	t := attr{w.name, h.String(), fi.ModTime().UnixNano(), uint32(fi.Mode().Perm())}
	return d.move(func(st reassemble.Store) error { return st.SetRef(w.name, h) }, "", &t)
}

// owePack records that there is something to pack. d.mu is held.
func (d *drops) owePack() error {
	if d.unpacked {
		return nil
	}
	if err := os.WriteFile(d.unpackedFile(), nil, 0o644); err != nil {
		return err
	}
	d.unpacked = true
	return nil
}

// yield stops the pack, join, rescan or chore under way, to go on later. d.mu is held.
func (d *drops) yield() {
	if d.packing != nil {
		d.packing()
	}
	if d.rescanning != nil {
		d.rescanning()
	}
	if d.joining != nil {
		d.joining()
	}
	for _, c := range d.chores() {
		if c.stop != nil {
			c.stop()
		}
	}
}

// packs packs the store each time files have been stored and then nothing has happened for
// o.Pack, or when asked to, joins the split files among them after o.Settle, and rescans the
// store, collects, sweeps or purges it when asked to, one at a time, until ctx is done. An ingest stops any: what it did is kept, and it goes on from there once all is quiet again.
func (d *drops) packs(ctx context.Context) {
	for {
		run, wait := d.nextPack(ctx)
		if run != nil {
			run()
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-d.packKick:
		case <-time.After(wait):
		}
	}
}

func (d *drops) nextPack(ctx context.Context) (run func(), wait time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	due := d.o.Pack > 0 && d.unpacked
	if d.paused || d.running > 0 || ctx.Err() != nil || !due && !d.packNow && !d.rescan && !d.unjoined && !slices.ContainsFunc(d.chores(), func(c *chore) bool { return c.asked }) {
		return nil, max(d.o.Pack, time.Second)
	}
	for _, c := range d.chores() { // before the rest, which may take hours
		if !c.asked {
			continue
		}
		if wait := time.Until(d.changed.Add(d.o.Settle)); wait > 0 && c.cut {
			return nil, wait
		}
		return d.choreRun(ctx, c), 0
	}
	if d.rescan { // before a pack, which takes what it stores
		if wait := time.Until(d.changed.Add(d.o.Settle)); wait > 0 && d.rescanCut {
			return nil, wait
		}
		return d.rescanRun(ctx), 0
	}
	if d.unjoined {
		if wait := time.Until(d.changed.Add(d.o.Settle)); wait > 0 && !d.packNow {
			return nil, wait
		}
		return d.joinRun(ctx), 0
	}
	if wait := time.Until(d.changed.Add(d.o.Pack)); wait > 0 && !d.packNow {
		return nil, wait
	}
	ctx, d.packing = context.WithCancel(ctx)
	return func() {
		// As the pack command does: its heap is large buffers, cheap to collect often.
		if os.Getenv("GOGC") == "" {
			defer debug.SetGCPercent(debug.SetGCPercent(10))
		}
		rep, err := d.a.Pack(ctx)
		d.mu.Lock()
		defer d.mu.Unlock()
		stopped := ctx.Err() != nil
		d.packing()
		d.packing = nil
		if err == nil || rep.Deltas > 0 {
			d.logf("packed: %s deltas of %s in place of %s, moved to trash, in %s", thousands(int64(rep.Deltas)), sizeText(rep.Added), sizeText(rep.Trashed), rep.Elapsed.Round(time.Millisecond))
		}
		switch {
		case stopped:
		case err != nil: // tried again once more is stored, or at the next mount
			d.unpacked, d.packNow = false, false
			d.logf("pack: %v", err)
		default:
			d.unpacked, d.packNow = false, false
			if err := os.Remove(d.unpackedFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
				d.logf("%v", err)
			}
		}
	}, 0
}

// rescanRun claims the rescan asked for. d.mu is held.
func (d *drops) rescanRun(ctx context.Context) func() {
	ctx, d.rescanning = context.WithCancel(ctx)
	d.rescanCut = false
	return func() {
		start := time.Now()
		rep, err := d.a.Rescan(ctx)
		d.mu.Lock()
		defer d.mu.Unlock()
		stopped := ctx.Err() != nil
		d.rescanning()
		d.rescanning = nil
		if rep.Decomposed+rep.Revised+rep.Joined > 0 {
			if err := d.owePack(); err != nil {
				d.logf("%v", err)
			}
		}
		if !stopped || rep.Tried > 0 {
			d.logf("rescanned: %d blobs tried, %d decomposed, %d revised, %d joined, %s moved to trash, %d objects do not build, in %s",
				rep.Tried, rep.Decomposed, rep.Revised, rep.Joined, sizeText(rep.Trashed), len(rep.Unbuildable), time.Since(start).Round(time.Millisecond))
		}
		if stopped {
			d.rescanCut = d.rescan
			return
		}
		d.rescan = false
		if err != nil {
			d.logf("rescan: %v", err)
		} else {
			d.unjoined = false
		}
	}
}

// choreRun claims c. d.mu is held.
func (d *drops) choreRun(ctx context.Context, c *chore) func() {
	ctx, c.stop = context.WithCancel(ctx)
	c.cut = false
	older := c.older
	return func() {
		err := c.do(ctx, older)
		d.mu.Lock()
		defer d.mu.Unlock()
		stopped := ctx.Err() != nil
		c.stop()
		c.stop = nil
		if stopped {
			c.cut = c.asked
			return
		}
		c.asked = false
		if err != nil {
			d.logf("%s: %v", c.name, err)
		}
	}
}

func (d *drops) collect(ctx context.Context, older *time.Duration) error {
	start := time.Now()
	rep, err := d.a.GC(ctx, reassemble.GCOptions{Older: older})
	if err == nil || rep.Swept > 0 {
		held := ""
		if rep.Held > 0 {
			held = fmt.Sprintf("; %s more held, by work on the store under way or lately done", thousands(int64(rep.Held)))
		}
		d.logf("gc: %s objects no ref reaches, %s, moved to trash%s, in %s",
			thousands(int64(rep.Swept)), sizeText(rep.Trashed), held, time.Since(start).Round(time.Millisecond))
	}
	return err
}

func (d *drops) sweepLeft(ctx context.Context, _ *time.Duration) error {
	start := time.Now()
	rep, err := d.a.Sweep(ctx, reassemble.SweepOptions{})
	if err == nil || rep.Files > 0 {
		kept := ""
		if len(rep.Kept) > 0 {
			kept = fmt.Sprintf("; kept %s, %s, which their objects do not build without", thousands(int64(len(rep.Kept))), sizeText(rep.KeptBytes))
		}
		d.logf("swept: %s files, %s, destroyed%s, in %s",
			thousands(int64(rep.Files)), sizeText(rep.Bytes), kept, time.Since(start).Round(time.Millisecond))
	}
	return err
}

func (d *drops) purgeTrash(ctx context.Context, older *time.Duration) error {
	start := time.Now()
	rep, err := d.a.Purge(ctx, reassemble.PurgeOptions{Older: older})
	if err == nil || rep.Blobs+rep.Recipes > 0 {
		var more string
		if rep.Proven > 0 {
			more = fmt.Sprintf("; %s objects, %s, built without it", thousands(int64(rep.Proven)), sizeText(rep.ProvenBytes))
		}
		if rep.Waiting > 0 {
			more += fmt.Sprintf("; %s more past the retention may still be needed", thousands(int64(rep.Waiting)))
		}
		d.logf("purged: %s blobs and %s recipes, %s on disk, destroyed%s, in %s",
			thousands(int64(rep.Blobs)), thousands(int64(rep.Recipes)), sizeText(rep.Freed), more, time.Since(start).Round(time.Millisecond))
	}
	const most = 5 // to say, of what may be thousands
	for _, f := range rep.Failed[:min(len(rep.Failed), most)] {
		of := strings.Join(f.Refs[:min(len(f.Refs), most)], ", ")
		if n := len(f.Refs) - most; n > 0 {
			of += fmt.Sprintf(" and %s more", thousands(int64(n)))
		}
		d.logf("purge: %s does not build without what is in trash, which is kept: the restore command brings it back. It is of %s", f.Object, of)
	}
	return err
}

// joinRun claims the join of what was stored in parts. d.mu is held.
func (d *drops) joinRun(ctx context.Context) func() {
	ctx, d.joining = context.WithCancel(ctx)
	return func() {
		start := time.Now()
		rep, err := d.a.JoinParts(ctx)
		d.mu.Lock()
		defer d.mu.Unlock()
		stopped := ctx.Err() != nil
		d.joining()
		d.joining = nil
		if rep.Joined > 0 || rep.Trashed > 0 {
			if err := d.owePack(); err != nil {
				d.logf("%v", err)
			}
			d.logf("split files joined: %d, %s moved to trash, in %s", rep.Joined, sizeText(rep.Trashed), time.Since(start).Round(time.Millisecond))
		}
		if stopped {
			return
		}
		d.unjoined = false
		if err != nil { // tried again once more is stored, or at the next rescan
			d.logf("join: %v", err)
		}
	}
}

// syncLog syncs the store's write-ahead log, which holds every commit not yet synced to
// store.db: a checkpoint syncs that before it starts the log over.
func syncLog(store string) error {
	f, err := os.OpenFile(filepath.Join(store, "store.db-wal"), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// handle is an open file: its spooled copy, or the object stored.
type handle struct {
	d      *drops
	w      *drop // open for writing
	f      *os.File
	stored reassemble.File
}

func (h *handle) readAt(p []byte, off int64) (int, error) {
	var r io.ReaderAt = h.stored
	if h.f != nil {
		r = h.f
	}
	n, err := r.ReadAt(p, off)
	if err == io.EOF {
		err = nil
	}
	return n, err
}

func (h *handle) close() error {
	if h.f == nil {
		return h.stored.Close()
	}
	if h.w != nil {
		h.d.mu.Lock()
		h.w.writers--
		h.d.touch(h.w)
		h.d.mu.Unlock()
	}
	return h.f.Close()
}
