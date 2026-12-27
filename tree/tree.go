// Package tree keeps a directory in step with a store's refs, for browsing: each ref at its
// name, a container as a directory of its members, empty files included, decoded content under
// the encoded member's name, a view of an object beside it as "object#view". A blob the store keeps as a file is hard-linked to it, so the tree costs
// no space for it; anything else (a blob held in store.db, a delta) is written once and its
// repeats linked to that copy. The tree's state is a manifest inside it (Manifest), so a
// sync touches only what changed.
//
// Files are the store's own: never chmod and edit one.
package tree

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/sqliteuri"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// Manifest is the tree's state, at the top of the tree.
const Manifest = ".reassemble-tree.db"

// partPrefix starts the name of a file being written, at the top of the tree: safeRef keeps
// refs off it.
const partPrefix = Manifest + ".part-"

const manifestSchema = `
CREATE TABLE IF NOT EXISTS refs (name TEXT PRIMARY KEY, root BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, ref TEXT NOT NULL, id BLOB NOT NULL, own INTEGER NOT NULL, name TEXT NOT NULL);
DROP INDEX IF EXISTS files_ref; -- never read
`

// Mode is how much of the store a sync looks at again.
type Mode int

const (
	// Refs walks only refs that are new or point elsewhere: enough after ingest or a ref
	// change, which add objects but change no stored one.
	Refs Mode = iota
	// Storage also checks every file against how the store now keeps its object: after
	// pack or gc, which turn blobs into deltas or remove them.
	Storage
	// Full walks every ref again, and checks storage: after rescan, which gives stored
	// objects new recipes without changing a ref.
	Full
)

// Report counts what a sync did. A file is linked to the store, copied from store.db, or
// rebuilt from a delta; a repeat of a copied or rebuilt object is linked to it.
type Report struct {
	Walked, Skipped                           int // refs
	Linked, Copied, Rebuilt, Removed, Clashes int
	CopiedBytes, RebuiltBytes                 int64
}

func (r Report) String() string {
	return fmt.Sprintf("%d refs walked, %d unchanged; %d linked, %d copied (%d bytes), %d rebuilt (%d bytes), %d removed, %d name clashes",
		r.Walked, r.Skipped, r.Linked, r.Copied, r.CopiedBytes, r.Rebuilt, r.RebuiltBytes, r.Removed, r.Clashes)
}

// file is a manifest row: a path's object, the name it has on disk (".zst" appended to a
// compressed blob's link), and whether the tree holds its only copy (own) or a store blob's.
type file struct {
	ref  string
	id   reassemble.Hash
	own  bool
	name string
}

type blobFile struct {
	path string
	zstd bool
}

type syncer struct {
	ctx   context.Context
	st    *fsstore.Store
	a     *reassemble.Archive
	dir   string
	log   io.Writer
	blobs map[reassemble.Hash]blobFile
	files map[string]file
	owned map[reassemble.Hash]string // an object the tree holds a copy of: a path to link to
	rep   Report
}

// Sync brings dir in step with st's refs, creating it (and its manifest) if absent; a
// directory that exists without a manifest is refused. Clashes, two members wanting one
// name, are logged to log and counted.
func Sync(ctx context.Context, st *fsstore.Store, a *reassemble.Archive, dir string, mode Mode, log io.Writer) (Report, error) {
	db, err := openManifest(ctx, dir)
	if err != nil {
		return Report{}, err
	}
	defer db.Close()
	if err := removeParts(dir); err != nil {
		return Report{}, err
	}
	s := &syncer{ctx: ctx, st: st, a: a, dir: dir, log: log, blobs: map[reassemble.Hash]blobFile{},
		files: map[string]file{}, owned: map[reassemble.Hash]string{}}
	if err := st.BlobFiles(func(h reassemble.Hash, p string, z bool) error {
		s.blobs[h] = blobFile{p, z}
		return nil
	}); err != nil {
		return Report{}, err
	}
	roots := map[string]reassemble.Hash{}
	if err := query(db, `SELECT name, root FROM refs`, func(rows *sql.Rows) error {
		var n string
		var b []byte
		if err := rows.Scan(&n, &b); err != nil {
			return err
		}
		roots[n] = reassemble.Hash(b)
		return nil
	}); err != nil {
		return Report{}, err
	}
	if err := query(db, `SELECT path, ref, id, own, name FROM files`, func(rows *sql.Rows) error {
		var p string
		var f file
		var b []byte
		if err := rows.Scan(&p, &f.ref, &b, &f.own, &f.name); err != nil {
			return err
		}
		f.id = reassemble.Hash(b)
		s.files[p] = f
		if f.own {
			s.owned[f.id] = f.name
		}
		return nil
	}); err != nil {
		return Report{}, err
	}
	refs, err := st.Refs()
	if err != nil {
		return Report{}, err
	}
	for name := range roots {
		if _, ok := refs[name]; !ok {
			if err := s.apply(db, name, nil, nil); err != nil {
				return s.rep, err
			}
		}
	}
	for name, h := range refs {
		if root, ok := roots[name]; ok && root == h && mode != Full {
			s.rep.Skipped++
			continue
		}
		want, dirs, err := s.walk(name, h)
		if err != nil {
			return s.rep, fmt.Errorf("%s: %w", name, err)
		}
		if err := s.apply(db, name, want, dirs); err != nil {
			return s.rep, fmt.Errorf("%s: %w", name, err)
		}
		if _, err := db.Exec(`INSERT OR REPLACE INTO refs VALUES (?, ?)`, name, h[:]); err != nil {
			return s.rep, err
		}
		s.rep.Walked++
	}
	if mode >= Storage {
		if err := s.restore(db); err != nil {
			return s.rep, err
		}
	}
	return s.rep, nil
}

// openManifest opens dir's manifest for this sync alone, until it is closed, waiting for
// another's: two at once would each place files the other does not know of.
func openManifest(ctx context.Context, dir string) (*sql.DB, error) {
	m := filepath.Join(dir, Manifest)
	if _, err := os.Stat(m); errors.Is(err, os.ErrNotExist) {
		if ents, err := os.ReadDir(dir); err == nil && len(ents) > 0 {
			// Another sync may have begun the tree since: its manifest comes before its files.
			if _, err := os.Stat(m); errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("tree: %s holds files but no %s: not a tree", dir, Manifest)
			}
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	for {
		db, err := sql.Open("sqlite", sqliteuri.File(m)+"?_pragma=locking_mode(EXCLUSIVE)&_txlock=immediate")
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(1)
		if _, err = db.ExecContext(ctx, `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`+manifestSchema); err == nil {
			return db, nil
		}
		db.Close() // a failed try keeps the lock it got, which would hold off the other's
		if e := (*sqlite.Error)(nil); !errors.As(err, &e) || e.Code()&0xff != sqlite3.SQLITE_BUSY {
			return nil, fmt.Errorf("tree: %s: %w", m, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100*time.Millisecond + rand.N(100*time.Millisecond)):
		}
	}
}

func query(db *sql.DB, q string, fn func(*sql.Rows) error) error {
	rows, err := db.Query(q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Walk lists what ref name, object h, puts in a tree, an object an op of reg encodes
// (reassemble.Encoding) as its content: each file's path (relative, by its
// object, an empty file's being that of no bytes, which the store may not hold) and the
// directories, some of them empty, that must exist. A member whose name
// another already holds, as a file or a directory, is logged to log and counted, not listed.
func Walk(reg *reassemble.Registry, st *fsstore.Store, name string, h reassemble.Hash, log io.Writer) (files map[string]reassemble.Hash, dirs map[string]bool, clashes int, err error) {
	if !safeRef(name) {
		fmt.Fprintf(log, "clash: ref %s\n", name)
		return nil, nil, 1, nil
	}
	w := &walker{reg: reg, st: st, log: log, files: map[string]reassemble.Hash{}, dirs: map[string]bool{}}
	err = w.place(h, filepath.FromSlash(name))
	return w.files, w.dirs, w.clashes, err
}

// safeRef reports whether ref name can be a path below the tree: not the manifest's own
// files (SQLite's journal and WAL names share its prefix), and on Windows no separator or
// drive syntax inside an element. A ref is otherwise a clean relative path (ValidRefName).
func safeRef(name string) bool {
	if reassemble.ValidRefName(name) != nil || strings.HasPrefix(strings.SplitN(name, "/", 2)[0], Manifest) {
		return false
	}
	return runtime.GOOS != "windows" || !strings.ContainsAny(name, `\:`)
}

func (s *syncer) walk(name string, h reassemble.Hash) (map[string]reassemble.Hash, map[string]bool, error) {
	files, dirs, clashes, err := Walk(s.a.Registry(), s.st, name, h, s.log)
	s.rep.Clashes += clashes
	return files, dirs, err
}

type walker struct {
	reg     *reassemble.Registry
	st      *fsstore.Store
	log     io.Writer
	files   map[string]reassemble.Hash
	dirs    map[string]bool
	clashes int
	within  []reassemble.Hash // the objects whose views are being placed
}

// place puts h's content at path, and its views beside it.
func (w *walker) place(h reassemble.Hash, path string) error {
	rs, err := w.st.Recipes(h)
	if err != nil {
		return err
	}
	for _, r := range rs {
		if content, ok := w.reg.Encoded(r); ok {
			return w.place(content, path)
		}
	}
	if err := w.placeContent(h, rs, path); err != nil {
		return err
	}
	if slices.Contains(w.within, h) { // a view may hold what it is a view of
		return nil
	}
	vs, err := w.st.Views(h)
	if err != nil {
		return err
	}
	w.within = append(w.within, h)
	defer func() { w.within = w.within[:len(w.within)-1] }()
	for _, v := range vs {
		if err := w.place(v.ID, path+"#"+strings.TrimPrefix(memberName(v.Name), "#")); err != nil {
			return err
		}
	}
	return nil
}

// placeContent puts h, of recipes rs, at path: a file, or a container's directory.
func (w *walker) placeContent(h reassemble.Hash, rs []*reassemble.Recipe, path string) error {
	container := reassemble.ListedRecipe(rs)
	if container == nil {
		if w.taken(path, false) {
			return nil
		}
		w.files[path] = h
		return nil
	}
	if w.taken(path, true) {
		return nil
	}
	w.dirs[path] = true
	for _, e := range container.Meta.Entries {
		p := filepath.Join(path, memberName(e.Path))
		if strings.HasSuffix(e.Path, "/") { // a zip's directory entry
			if !w.taken(p, true) {
				w.dirs[p] = true
			}
			continue
		}
		if e.Empty {
			w.empty(p)
		} else if in := container.Inputs[e.Input].Ref; in != nil {
			if err := w.place(in.ID, p); err != nil {
				return err
			}
		}
	}
	for _, e := range container.Meta.Empty {
		w.empty(filepath.Join(path, memberName(e.Path)))
	}
	return nil
}

func (w *walker) empty(path string) {
	if !w.taken(path, false) {
		w.files[path] = w.st.Identity().Sum(nil)
	}
}

// taken reports, and logs, a clash at path: a file already there, a directory where a file
// is wanted, or a file where a directory or a parent of path must be.
func (w *walker) taken(path string, dir bool) bool {
	_, file := w.files[path]
	clash := file || (!dir && w.dirs[path])
	for p := filepath.Dir(path); !clash && p != "." && p != string(filepath.Separator); p = filepath.Dir(p) {
		_, clash = w.files[p]
	}
	if clash {
		w.clashes++
		fmt.Fprintf(w.log, "clash: %s\n", path)
	}
	return clash
}

// memberName is an entry's path made safe to join below its container's directory. A
// part named after its container ("image#ext4-metadata") keeps only the part's own name.
func memberName(p string) string {
	if i := strings.LastIndexByte(p, '#'); i >= 0 {
		p = p[i:]
	}
	p = strings.TrimPrefix(filepath.Clean("/"+filepath.FromSlash(p)), string(filepath.Separator))
	if p == "" {
		return "_"
	}
	return p
}

// apply makes ref name's part of the tree hold want and dirs (nil: nothing), removing
// first what it no longer holds, and records it.
func (s *syncer) apply(db *sql.DB, name string, want map[string]reassemble.Hash, dirs map[string]bool) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var gone []string
	for p, f := range s.files {
		if f.ref != name {
			continue
		}
		if id, ok := want[p]; ok && id == f.id {
			continue
		}
		if err := s.remove(tx, p, f); err != nil {
			return err
		}
		gone = append(gone, p)
	}
	for d := range dirs {
		if err := s.mkdirAll(d); err != nil {
			return err
		}
	}
	for p, id := range want {
		if f, ok := s.files[p]; ok && f.id == id {
			continue
		}
		if err := s.put(tx, name, p, id); err != nil {
			return err
		}
	}
	for _, p := range gone {
		s.prune(filepath.Dir(p), dirs)
	}
	if want == nil {
		if _, err := tx.Exec(`DELETE FROM refs WHERE name = ?`, name); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// restore re-places each file whose object the store keeps otherwise than when it was
// placed: a store blob gone (to a delta, or gc) or replaced, or a copy now a store blob.
func (s *syncer) restore(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for p, f := range s.files {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		b, stored := s.blobs[f.id]
		if f.own && !stored {
			continue
		}
		if !f.own && stored && b.zstd == strings.HasSuffix(f.name, ".zst") && same(filepath.Join(s.dir, f.name), b.path) {
			continue
		}
		if err := s.remove(tx, p, f); err != nil {
			return err
		}
		if err := s.put(tx, f.ref, p, f.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func same(a, b string) bool {
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	return err == nil && os.SameFile(fa, fb)
}

func (s *syncer) remove(tx *sql.Tx, p string, f file) error {
	if err := os.Remove(filepath.Join(s.dir, f.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM files WHERE path = ?`, p); err != nil {
		return err
	}
	delete(s.files, p)
	if f.own && s.owned[f.id] == f.name {
		delete(s.owned, f.id)
	}
	s.rep.Removed++
	return nil
}

// put places object id at path p, recording it for ref.
func (s *syncer) put(tx *sql.Tx, ref, p string, id reassemble.Hash) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if err := s.mkdirAll(filepath.Dir(p)); err != nil {
		return err
	}
	f := file{ref: ref, id: id, name: p}
	var err error
	if b, ok := s.blobs[id]; ok {
		if b.zstd {
			f.name += ".zst"
		}
		if err = s.link(b.path, f.name); err == nil {
			s.rep.Linked++
		}
	} else if src, ok := s.owned[id]; ok {
		f.own = true
		if err = s.link(filepath.Join(s.dir, src), f.name); err == nil {
			s.rep.Linked++
		}
	} else {
		f.own = true
		err = s.write(id, f.name)
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT OR REPLACE INTO files VALUES (?, ?, ?, ?, ?)`, p, ref, id[:], f.own, f.name); err != nil {
		return err
	}
	s.files[p] = f
	if f.own {
		s.owned[id] = f.name
	}
	return nil
}

// link hard-links src at name, replacing whatever the manifest does not account for there:
// what an interrupted sync left.
func (s *syncer) link(src, name string) error {
	dst := filepath.Join(s.dir, name)
	err := os.Link(src, dst)
	if errors.Is(err, os.ErrExist) {
		if err = os.RemoveAll(dst); err == nil {
			err = os.Link(src, dst)
		}
	}
	return err
}

// removeParts removes what interrupted syncs were writing. The manifest is held, so no other
// sync is writing.
func removeParts(dir string) error {
	es, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range es {
		if strings.HasPrefix(e.Name(), partPrefix) {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// write puts object id at name: from store.db, or built (and verified) from its recipe.
func (s *syncer) write(id reassemble.Hash, name string) error {
	dst := filepath.Join(s.dir, name)
	// Never a name a ref can have: a file there may be a link to a store blob.
	f, err := os.CreateTemp(s.dir, partPrefix+"*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cw := &countWriter{w: f}
	bw := bufio.NewWriterSize(cw, 1<<20)
	b, err := s.st.OpenBlob(id)
	empty := errors.Is(err, reassemble.ErrNotFound) && id == s.st.Identity().Sum(nil)
	built := errors.Is(err, reassemble.ErrNotFound) && !empty
	switch {
	case empty:
		err = nil
	case built:
		err = s.a.Build(s.ctx, id, bw)
	case err == nil:
		_, err = io.Copy(bw, b)
		b.Close()
	}
	err = errors.Join(err, bw.Flush(), f.Chmod(0o444), f.Close())
	if err == nil {
		if err = os.RemoveAll(dst); err == nil {
			err = os.Rename(tmp, dst)
		}
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if built {
		s.rep.Rebuilt++
		s.rep.RebuiltBytes += cw.n
	} else {
		s.rep.Copied++
		s.rep.CopiedBytes += cw.n
	}
	return nil
}

// mkdirAll makes directory d under the tree, removing a file in its way that the manifest
// does not account for.
func (s *syncer) mkdirAll(d string) error {
	full := filepath.Join(s.dir, d)
	err := os.MkdirAll(full, 0o755)
	if err == nil {
		return nil
	}
	for p := d; p != "." && p != string(filepath.Separator); p = filepath.Dir(p) {
		if fi, serr := os.Lstat(filepath.Join(s.dir, p)); serr == nil && !fi.IsDir() {
			if _, tracked := s.files[p]; tracked {
				return err
			}
			if rerr := os.Remove(filepath.Join(s.dir, p)); rerr != nil {
				return rerr
			}
			return os.MkdirAll(full, 0o755)
		}
	}
	return err
}

// prune removes d and its parents while they are empty and not wanted.
func (s *syncer) prune(d string, keep map[string]bool) {
	for ; d != "." && d != string(filepath.Separator) && !keep[d]; d = filepath.Dir(d) {
		if os.Remove(filepath.Join(s.dir, d)) != nil {
			return
		}
	}
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
