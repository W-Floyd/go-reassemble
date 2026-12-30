// Package fsstore is a reassemble.Store on disk, in a directory that several processes may
// share. The directory holds:
//
//	store.db              SQLite: settings, every blob's size, small blobs' bytes, recipes, alias and path index, refs (see db.go)
//	blobs/9f/9f2c…[.zst]  bytes of blobs of LargeBlob bytes or more, raw or compressed (see seekable.go)
//	trash/9f/9f2c….WHEN.RANDOM.WHY[.zst]  those of blobs deleted, until purged (see trash.go)
//	tmp/run-N/            files on their way in, of one open of the store (see tempfiles.go)
//	tmp/run-N.lock        locked for as long as that lives
//	tmp.lock              locked while those are made and removed
//
// store.db alone says which blobs exist, their sizes and encodings; a large blob's file only
// holds its bytes. A file without a row is left by an adoption that never committed, or by a
// deletion, whose row in trash says so, until a checkpoint lets it move there. Large blobs are written to tmp/ and renamed into place, so writing the same
// content twice is harmless.
package fsstore

import (
	"bufio"
	"bytes"
	"cmp"
	"container/list"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// Format is the store layout version this package writes, kept in store.db's user_version.
// Like an op version it is frozen: readers support every format ever written. 2 has a log of
// refs moved (reflog.go), which a build of 1 would not keep to.
const Format = 2

// LargeBlob is the size from which a blob is a file rather than a row: at 1M objects a 64
// KiB cut left 10k files and used no more disk than 16 KiB (spike/storebench).
const LargeBlob = 64 << 10

var ctx = context.Background()

type Store struct {
	*core
	db     *db
	parent *Store // of a view (BatchScope)
}

// core is what a store and its views share.
type core struct {
	dir     string
	tmp     string      // scratch space: scratch's, or one of its own for a read-only store
	scratch *scratchDir // nil for a read-only store
	id      reassemble.HashAlgo
	written atomic.Int64
	dropped atomic.Int64
	copies  reassemble.CopyState

	purgedMu sync.Mutex
	purged   []string // files under trash/ of rows destroyed, for FlushTrash
}

// Written is how many bytes the store has written to files of blobs and scratch space since
// it was opened; store.db's writes are not counted.
func (s *Store) Written() int64 { return s.written.Load() }

// Dropped is how many of those were written to scratch files discarded without being
// adopted: copies of objects decomposed rather than stored, inputs built for ops.
func (s *Store) Dropped() int64 { return s.dropped.Load() }

// countWriter counts what it passes on to the store's Written.
type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c countWriter) Write(p []byte) (int, error) {
	k, err := c.w.Write(p)
	c.n.Add(int64(k))
	return k, err
}

// Settings choose how a new store works.
type Settings struct {
	// Hash names its objects, for good; "" is reassemble.DefaultHash.
	Hash reassemble.HashAlgo
	// Aliases are the alias kinds the alias step computes, and OptionalAliases those it
	// computes when there is time (Store.OptionalAliasKinds); nil is
	// reassemble.DefaultAliasKinds and DefaultOptionalAliasKinds. They can be changed later.
	Aliases, OptionalAliases []reassemble.DigestKind
}

// Init creates a store in dir with the default settings, or opens the one there.
func Init(dir string) (*Store, error) { return InitWith(dir, Settings{}) }

// InitWith creates a store in dir with settings set, or opens the one there, which must have
// been created with the same hash.
func InitWith(dir string, set Settings) (*Store, error) {
	if set.Hash == "" {
		set.Hash = reassemble.DefaultHash
	}
	if _, err := reassemble.ParseHashAlgo(string(set.Hash)); err != nil {
		return nil, err
	}
	if set.Aliases == nil {
		set.Aliases = reassemble.DefaultAliasKinds()
	}
	if set.OptionalAliases == nil {
		set.OptionalAliases = reassemble.DefaultOptionalAliasKinds()
	}
	s, err := open(dir, &set, false)
	if err == nil && s.id != set.Hash {
		s.Close()
		return nil, fmt.Errorf("fsstore: %s names objects by %s, not %s", dir, s.id, set.Hash)
	}
	return s, err
}

// Open opens an existing store.
func Open(dir string) (*Store, error) { return open(dir, nil, false) }

// OpenReadOnly opens an existing store, of this build's schema, without writing to it: not
// its database, its blobs or its tmp, nor folding its write-ahead log in on Close. A write
// fails with ErrReadOnly. Its scratch files go to a directory of its own under the system's,
// removed on Close. Its reads pin nothing, so a GC by a process writing to the store can
// delete what one is reading, which then fails.
func OpenReadOnly(dir string) (*Store, error) { return open(dir, nil, true) }

func open(dir string, create *Settings, ro bool) (s *Store, err error) {
	if create == nil {
		if _, err := os.Stat(filepath.Join(dir, "store.db")); err != nil {
			return nil, fmt.Errorf("fsstore: %s is not a store: %w", dir, err)
		}
	}
	var tmp string
	var scratch *scratchDir
	if ro {
		if tmp, err = os.MkdirTemp("", "fsstore-ro-*"); err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				os.RemoveAll(tmp)
			}
		}()
	} else {
		for _, d := range []string{"blobs", "tmp"} {
			if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
				return nil, err
			}
		}
		if scratch, err = openScratch(dir); err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				scratch.close()
			}
		}()
		tmp = scratch.path
		removeStaleJournals(filepath.Join(dir, journalsDir))
	}
	db, err := openDB(dir, create, ro)
	if err != nil {
		return nil, err
	}
	s = &Store{core: &core{dir: dir, tmp: tmp, scratch: scratch}, db: db}
	v, err := s.setting("hash")
	if err == nil {
		s.id, err = reassemble.ParseHashAlgo(v)
	}
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("fsstore: %s: %w", dir, err)
	}
	if !ro {
		db.bg.Add(2)
		go s.fillInBackground()
		go s.settleInBackground()
	}
	return s, nil
}

func (s *Store) Identity() reassemble.HashAlgo { return s.id }

// Close folds the write-ahead log back into store.db; the store must not be used afterwards.
func (s *Store) Close() error {
	if s.db.ro {
		return errors.Join(s.db.Close(), os.RemoveAll(s.tmp))
	}
	s.db.stopBackground()
	// It waits for every other process's readers, as long as the busy timeout allows; held
	// back, it leaves the log to the next.
	_, err := s.db.Exec(`PRAGMA busy_timeout=1000; PRAGMA wal_checkpoint(TRUNCATE)`)
	if cerr := s.db.Close(); err == nil {
		err = cerr
	}
	if cerr := s.scratch.close(); err == nil {
		err = cerr
	}
	return err
}

func (s *Store) Dir() string     { return s.dir }
func (s *Store) TempDir() string { return s.tmp }

func shard(root, hex string) string { return filepath.Join(root, hex[:2], hex) }

func (s *Store) blobPath(h reassemble.Hash) string {
	return shard(filepath.Join(s.dir, "blobs"), h.String())
}

// A blob is stored raw at blobPath, or compressed at blobPath+".zst" (see seekable.go).
const zstSuffix = ".zst"

// minSaving is how much smaller compression must make a blob for it to be stored
// compressed; below that, raw bytes are cheaper to read.
const minSaving = 0.05

func (s *Store) BlobSize(h reassemble.Hash) (int64, error) {
	var size int64
	err := s.db.rowOf([]reassemble.Hash{h}, `SELECT size FROM blobs WHERE id = ?`, []any{h[:]}, &size)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("%w: blob %s", reassemble.ErrNotFound, h)
	}
	return size, err
}

type smallBlob struct{ *bytes.Reader }

func (smallBlob) Close() error { return nil }

type blob struct {
	*os.File
	size int64
}

func (b blob) Size() int64 { return b.size }

func (s *Store) OpenBlob(h reassemble.Hash) (reassemble.Blob, error) {
	var data []byte
	var z, file bool
	var stored sql.NullInt64
	err := s.db.rowOf([]reassemble.Hash{h}, `SELECT zstd, data IS NULL, data, stored FROM blobs WHERE id = ?`, []any{h[:]}, &z, &file, &data, &stored)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("%w: blob %s", reassemble.ErrNotFound, h)
	case err != nil:
		return nil, fmt.Errorf("fsstore: blob %s: %w", h, err)
	case file:
		return s.openFile(h, z, stored)
	case z:
		if data, err = zdec.DecodeAll(data, nil); err != nil {
			return nil, fmt.Errorf("fsstore: blob %s: %w", h, err)
		}
	}
	return smallBlob{bytes.NewReader(data)}, nil
}

// BlobFile is the file holding blob h, and whether it is zstd-compressed; path is "" for a
// blob held in store.db. The file is read-only: it is the store's only copy.
func (s *Store) BlobFile(h reassemble.Hash) (path string, zstd bool, err error) {
	var file bool
	err = s.db.rowOf([]reassemble.Hash{h}, `SELECT zstd, data IS NULL FROM blobs WHERE id = ?`, []any{h[:]}, &zstd, &file)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", false, fmt.Errorf("%w: blob %s", reassemble.ErrNotFound, h)
	case err != nil || !file:
		return "", zstd, err
	case zstd:
		return s.blobPath(h) + zstSuffix, true, nil
	}
	return s.blobPath(h), false, nil
}

// BlobAsStored is what holds blob h, for sending it on without decoding it: its file, as
// BlobFile, or, path being "", its row's bytes, one zstd stream if zstd. size is the blob's.
func (s *Store) BlobAsStored(h reassemble.Hash) (path string, data []byte, zstd bool, size int64, err error) {
	var file bool
	err = s.db.rowOf([]reassemble.Hash{h}, `SELECT zstd, data IS NULL, data, size FROM blobs WHERE id = ?`, []any{h[:]}, &zstd, &file, &data, &size)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", nil, false, 0, fmt.Errorf("%w: blob %s", reassemble.ErrNotFound, h)
	case err != nil || !file:
		return "", data, zstd, size, err
	case zstd:
		return s.blobPath(h) + zstSuffix, nil, true, size, nil
	}
	return s.blobPath(h), nil, false, size, nil
}

// BlobFiles calls fn with every blob held in a file, as BlobFile gives it.
func (s *Store) BlobFiles(fn func(h reassemble.Hash, path string, zstd bool) error) error {
	return s.db.rows(`SELECT id, zstd FROM blobs WHERE data IS NULL`, nil, func(rows *sql.Rows) error {
		var b []byte
		var z bool
		if err := rows.Scan(&b, &z); err != nil {
			return err
		}
		h, err := hashOf(b)
		if err != nil {
			return err
		}
		p := s.blobPath(h)
		if z {
			p += zstSuffix
		}
		return fn(h, p, z)
	})
}

// filePath is where blob h's file is, compressed or not.
func (s *Store) filePath(h reassemble.Hash, z bool) string {
	if z {
		return s.blobPath(h) + zstSuffix
	}
	return s.blobPath(h)
}

// DamagedBlobs is reassemble.BlobChecker's.
func (s *Store) DamagedBlobs(ctx context.Context, hs []reassemble.Hash) (map[reassemble.Hash]bool, error) {
	type file struct {
		h      reassemble.Hash
		z      bool
		stored sql.NullInt64
	}
	var files []file
	q, args := `SELECT id, zstd, stored FROM blobs WHERE data IS NULL`, []any(nil)
	if hs != nil {
		q, args = damagedIn, []any{idList(hs)}
	}
	if err := s.db.read(hs, func(on querier) error {
		return scanRowsCtx(ctx, on, q, args, func(rows *sql.Rows) error {
			var b []byte
			var f file
			err := rows.Scan(&b, &f.z, &f.stored)
			if err == nil {
				f.h, err = hashOf(b)
			}
			files = append(files, f)
			return err
		})
	}); err != nil {
		return nil, err
	}
	var out map[reassemble.Hash]bool
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if whole, err := s.wholeFile(f.h, f.z, f.stored); err != nil {
			return nil, err
		} else if !whole {
			if out == nil {
				out = map[reassemble.Hash]bool{}
			}
			out[f.h] = true
		}
	}
	return out, nil
}

// StoredBlob is reassemble.BlobChecker's.
func (s *Store) StoredBlob(h reassemble.Hash) (ok bool, err error) {
	err = s.db.read([]reassemble.Hash{h}, func(on querier) error {
		ok, err = s.storedBlob(on, h)
		return err
	})
	return ok, err
}

func (s *Store) storedBlob(on querier, h reassemble.Hash) (bool, error) {
	var z, file bool
	var stored sql.NullInt64
	err := on.QueryRowContext(ctx, `SELECT zstd, data IS NULL, stored FROM blobs WHERE id = ?`, h[:]).Scan(&z, &file, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	} else if err != nil || !file {
		return err == nil, err
	}
	return s.wholeFile(h, z, stored)
}

// wholeFile reports whether blob h's file is there, and of stored bytes if that is known.
func (s *Store) wholeFile(h reassemble.Hash, z bool, stored sql.NullInt64) (bool, error) {
	fi, err := os.Stat(s.filePath(h, z))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return !stored.Valid || fi.Size() == stored.Int64, nil
}

// openFile opens the file of blob h, of stored bytes if that is known. Gone since its row was
// read (deleted, its row with it, by pack or GC), or of another size, it is not found: what
// reads it goes on by a recipe, if there is one.
func (s *Store) openFile(h reassemble.Hash, z bool, stored sql.NullInt64) (reassemble.Blob, error) {
	if fi, err := os.Stat(s.filePath(h, z)); err == nil && stored.Valid && fi.Size() != stored.Int64 {
		return nil, fmt.Errorf("%w: blob %s: its file is of %d bytes, not %d", reassemble.ErrNotFound, h, fi.Size(), stored.Int64)
	}
	b, err := s.openFileOf(h, z)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: blob %s: %w", reassemble.ErrNotFound, h, err)
	}
	return b, err
}

func (s *Store) openFileOf(h reassemble.Hash, z bool) (reassemble.Blob, error) {
	return openForm(s.filePath(h, z), z)
}

func openForm(p string, z bool) (reassemble.Blob, error) {
	if z {
		return openSeekable(p)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return blob{f, fi.Size()}, nil
}

// StoredSizes calls fn with every blob and the bytes it takes on disk: its file, compressed
// or not, or its row's data for a small one kept in the database.
func (s *Store) StoredSizes(fn func(h reassemble.Hash, stored int64) error) error {
	type blob struct {
		h      reassemble.Hash
		zstd   bool
		inline int64 // -1: stat its file
	}
	var all []blob
	err := s.db.rows(`SELECT id, zstd, coalesce(`+storedCol+`, -1) FROM blobs`, nil, func(rows *sql.Rows) error {
		var b []byte
		var bl blob
		err := rows.Scan(&b, &bl.zstd, &bl.inline)
		if err == nil {
			bl.h, err = hashOf(b)
		}
		all = append(all, bl)
		return err
	})
	if err != nil {
		return err
	}
	for _, b := range all {
		n := b.inline
		if n < 0 {
			p := s.blobPath(b.h)
			if b.zstd {
				p += zstSuffix
			}
			fi, err := os.Stat(p)
			if err != nil {
				return err
			}
			n = fi.Size()
		}
		if err := fn(b.h, n); err != nil {
			return err
		}
	}
	return nil
}

// Totals reads the running totals the blobs table's triggers keep.
func (s *Store) Totals() (reassemble.Totals, error) {
	var t reassemble.Totals
	err := s.db.row(`SELECT blobs, bytes, stored, unknown FROM totals`, nil, &t.Blobs, &t.Bytes, &t.Stored, &t.Unknown)
	return t, err
}

// BackfillTotals records the stored size of each blob lacking one, by a stat of its file
// (a small blob's is its row's data, already known): a store made before they were kept. A
// blob whose file is gone is left, and the first such error returned at the end. It then
// indexes the sizes (sizesSchema), once, writes waiting: opening a large store would take minutes.
func (s *Store) BackfillTotals() error {
	var firstErr error
	var after int64 // rowid
	for {
		type row struct {
			h      reassemble.Hash
			zstd   bool
			stored int64 // -1: stat the file
		}
		var rows []row
		err := s.db.rows(`SELECT rowid, id, zstd, CASE WHEN data IS NULL THEN -1 ELSE length(data) END FROM blobs WHERE rowid > ? AND stored IS NULL ORDER BY rowid LIMIT 4096`, []any{after}, func(r *sql.Rows) error {
			var b []byte
			var x row
			err := r.Scan(&after, &b, &x.zstd, &x.stored)
			if err == nil {
				x.h, err = hashOf(b)
			}
			rows = append(rows, x)
			return err
		})
		if err != nil || len(rows) == 0 {
			if err == nil {
				err = cmp.Or(firstErr, s.indexSizes())
			}
			return err
		}
		for i := range rows {
			if rows[i].stored >= 0 {
				continue
			}
			p := s.blobPath(rows[i].h)
			if rows[i].zstd {
				p += zstSuffix
			}
			fi, err := os.Stat(p)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			rows[i].stored = fi.Size()
		}
		err = s.Batch(func() error {
			for _, r := range rows {
				if r.stored < 0 {
					continue
				}
				if err := s.db.exec(`UPDATE blobs SET stored = ? WHERE id = ? AND stored IS NULL`, r.stored, r.h[:]); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
}

func (s *Store) Blobs(fn func(reassemble.Hash, int64) error) error {
	type blob struct {
		h    reassemble.Hash
		size int64
	}
	var all []blob // read first: fn may write
	err := s.db.rows(`SELECT id, size FROM blobs`, nil, func(rows *sql.Rows) error {
		var b []byte
		var bl blob
		err := rows.Scan(&b, &bl.size)
		if err == nil {
			bl.h, err = hashOf(b)
		}
		all = append(all, bl)
		return err
	})
	if err != nil {
		return err
	}
	for _, b := range all {
		if err := fn(b.h, b.size); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) AllRecipes(fn func(*reassemble.Recipe) error) error {
	rs, err := s.recipes(`SELECT target, id, body FROM recipes`) // all read first: fn may write
	if err != nil {
		return err
	}
	for _, r := range rs {
		if err := fn(r); err != nil {
			return err
		}
	}
	return nil
}

// tempFile holds its bytes in memory until they reach LargeBlob, the size at which a blob
// becomes a file: most ingested objects are small, and a file each cost a create, writes,
// reads and an unlink (a third of ingest's syscall time on three portable-ruby releases).
type tempFile struct {
	s       *Store
	buf     []byte
	f       *os.File
	n       int64 // written to f
	adopted bool
	done    bool
}

func (t *tempFile) Write(p []byte) (int, error) {
	if t.done {
		return 0, os.ErrClosed
	}
	if t.f == nil && len(t.buf)+len(p) < LargeBlob {
		t.buf = append(t.buf, p...)
		return len(p), nil
	}
	if t.f == nil {
		f, err := createTemp(t.s.TempDir(), "temp-*")
		if err != nil {
			return 0, err
		}
		t.f = f
		k, err := f.Write(t.buf)
		t.wrote(k)
		if err != nil {
			return 0, err
		}
		t.buf = nil
	}
	k, err := t.f.Write(p)
	t.wrote(k)
	return k, err
}

func (t *tempFile) wrote(k int) {
	t.n += int64(k)
	t.s.written.Add(int64(k))
}

func (t *tempFile) ReadAt(p []byte, off int64) (int, error) {
	if t.f != nil {
		return t.f.ReadAt(p, off)
	}
	if t.done {
		return 0, os.ErrClosed
	}
	if off < 0 {
		return 0, fmt.Errorf("fsstore: negative offset %d", off)
	}
	if off >= int64(len(t.buf)) {
		return 0, io.EOF
	}
	n := copy(p, t.buf[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (t *tempFile) Discard() error {
	if !t.done && !t.adopted {
		t.s.dropped.Add(t.n)
	}
	t.done, t.buf = true, nil
	if t.f == nil {
		return nil
	}
	t.f.Close()
	err := os.Remove(t.f.Name())
	t.f = nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Store) CreateTemp() (reassemble.TempFile, error) { return &tempFile{s: s}, nil }

func (s *Store) AdoptBlob(tf reassemble.TempFile, d reassemble.Digests) error {
	if s.db.ro {
		tf.Discard()
		return ErrReadOnly
	}
	var size int64
	switch t := tf.(type) {
	case *tempFile:
		t.adopted = true
		defer t.Discard()
		size = int64(len(t.buf))
		if t.f != nil {
			fi, err := t.f.Stat()
			if err != nil {
				return err
			}
			size = fi.Size()
		}
	case *blobTemp:
		t.adopted = true
		defer t.Discard()
		if err := t.seal(); err != nil {
			return err
		}
		size = t.n
	default:
		return fmt.Errorf("fsstore: %T is not this store's temporary file", tf)
	}
	if size != d.Size {
		return fmt.Errorf("fsstore: blob %s: %d bytes, want %d", d.ID, size, d.Size)
	}
	if ok, err := s.StoredBlob(d.ID); ok || err != nil {
		return err
	}
	if t, ok := tf.(*blobTemp); ok {
		return s.adoptBlobTemp(t, d)
	}
	t := tf.(*tempFile)
	if t.f == nil {
		return s.adoptSmall(t.buf, d)
	}
	path := t.f.Name()
	if err := t.f.Close(); err != nil {
		return err
	}
	return s.adoptRaw(path, d)
}

// adoptRaw makes the raw file at path the blob d, compressed if that pays.
func (s *Store) adoptRaw(path string, d reassemble.Digests) error {
	src, z, err := s.maybeCompress(path, d.Size)
	if err != nil {
		return err
	}
	if z {
		defer os.Remove(src)
	}
	return s.place(src, z, d)
}

// unsynced is what a commit has to make durable first.
type unsynced struct {
	files []string // and their names
	dirs  []string // the names in them alone
}

func (u *unsynced) add(v unsynced) {
	u.files, u.dirs = append(u.files, v.files...), append(u.dirs, v.dirs...)
}

func (u unsynced) sync() error {
	var s syncer
	dirs := map[string]bool{}
	for _, p := range u.files {
		if err := s.sync(p); err != nil {
			return err
		}
		dirs[filepath.Dir(p)] = true
	}
	for _, d := range u.dirs {
		dirs[d] = true
	}
	for d := range dirs {
		if err := s.sync(d); err != nil {
			return err
		}
	}
	return s.flush()
}

func syncPath(p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// maybeCompress writes path's contents compressed to a new temporary file, and returns that
// file if it is enough smaller, or path otherwise.
func (s *Store) maybeCompress(path string, size int64) (string, bool, error) {
	if size == 0 {
		return path, false, nil
	}
	in, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer in.Close()
	if ok, err := worthCompressing(in, size); err != nil || !ok {
		return path, false, err
	}
	out, err := createTemp(s.TempDir(), "zst-*")
	if err != nil {
		return "", false, err
	}
	w := bufio.NewWriterSize(countWriter{out, &s.written}, 1<<20)
	n, err := compress(w, in, size)
	if err == nil {
		err = w.Flush()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil || float64(n) > (1-minSaving)*float64(size) {
		os.Remove(out.Name())
		return path, false, err
	}
	return out.Name(), true, nil
}

// sampleFrames is how many frames of a large blob are compressed to judge it before the
// whole is. A 2 GB blob of random bytes took 3.5 s to compress in full only to be stored
// raw.
const sampleFrames = 8

// worthCompressing reports whether a blob might save minSaving, from frames spread across
// it: false only if none of them does. Small blobs are simply compressed.
func worthCompressing(r io.ReaderAt, size int64) (bool, error) {
	frames := (size + chunkSize - 1) / chunkSize
	if frames <= 2*sampleFrames {
		return true, nil
	}
	buf := make([]byte, chunkSize)
	for i := range int64(sampleFrames) {
		off := i * (frames / sampleFrames) * chunkSize
		n, err := r.ReadAt(buf, off)
		if err != nil && err != io.EOF {
			return false, err
		}
		if float64(len(blobEnc.EncodeAll(buf[:n], nil))) <= (1-minSaving)*float64(n) {
			return true, nil
		}
	}
	return false, nil
}

var (
	// Small blobs and recipe bodies, from every reader and writer in the process: one coder
	// each would queue them all on a core. An encoder holds ~20 MiB at the default 8 MiB
	// window, ~5 MiB at 1 MiB, which only matches farther back than a small blob reaches;
	// stores wait on SQLite's write lock beyond a few at once.
	zenc, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBetterCompression), zstd.WithWindowSize(1<<20),
		zstd.WithEncoderConcurrency(min(runtime.GOMAXPROCS(0), 8)))
	zdec, _ = zstd.NewReader(nil, zstd.WithDecoderConcurrency(0))
)

func (s *Store) Recipes(h reassemble.Hash) ([]*reassemble.Recipe, error) {
	return s.recipesOf([]reassemble.Hash{h}, recipesOfTarget, h[:])
}

func (s *Store) Generation() (reassemble.Generation, error) { return s.db.generation() }

func (s *Store) LookupForPlan(hs []reassemble.Hash) (map[reassemble.Hash]int64, map[reassemble.Hash][]*reassemble.Recipe, error) {
	sizes, recipes := map[reassemble.Hash]int64{}, map[reassemble.Hash][]*reassemble.Recipe{}
	if len(hs) == 0 {
		return sizes, recipes, nil
	}
	// At one snapshot: an object turned from a recipe into a blob between two has neither.
	err := s.db.snapshot(hs, func(on querier) error {
		for c := range slices.Chunk(hs, 1000) { // SQLite takes 32,766 variables; a zip can have more members
			in, args := placeholders(len(c)), make([]any, len(c))
			for i := range c {
				args[i] = c[i][:]
			}
			if err := scanRows(on, `SELECT id, size FROM blobs WHERE id IN (`+in+`)`, args, func(rows *sql.Rows) error {
				var b []byte
				var n int64
				if err := rows.Scan(&b, &n); err != nil {
					return err
				}
				h, err := hashOf(b)
				sizes[h] = n
				return err
			}); err != nil {
				return err
			}
			rs, err := scanRecipes(on, `SELECT target, id, body FROM recipes WHERE target IN (`+in+`) ORDER BY target, id`, args)
			if err != nil {
				return err
			}
			for _, r := range rs {
				recipes[r.Target.ID] = append(recipes[r.Target.ID], r)
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return sizes, recipes, nil
}

func (s *Store) recipes(q string, args ...any) ([]*reassemble.Recipe, error) {
	return s.recipesOf(nil, q, args...)
}

// recipesOf is recipes for a read of only hs's rows (nil: any rows, read as rows reads).
func (s *Store) recipesOf(hs []reassemble.Hash, q string, args ...any) ([]*reassemble.Recipe, error) {
	var out []*reassemble.Recipe
	err := s.db.read(hs, func(on querier) (err error) {
		out, err = scanRecipes(on, q, args)
		return err
	})
	return out, err
}

func scanRecipes(on querier, q string, args []any) ([]*reassemble.Recipe, error) {
	var out []*reassemble.Recipe
	err := scanRows(on, q, args, func(rows *sql.Rows) error {
		var target, id, z []byte
		if err := rows.Scan(&target, &id, &z); err != nil {
			return err
		}
		r, err := decodeRecipe(target, id, z)
		out = append(out, r)
		return err
	})
	return out, err
}

// decodedRecipes keeps decoded recipes by ID and row: the ID leaves out Meta, which the row
// holds, and stores may differ in it. An archive's plan cache is emptied by another process's
// writes: without this, range reads beside them decode a recipe of thousands of inputs each time.
var decodedRecipes = &recipeCache{max: 64 << 20, m: map[reassemble.Hash]*list.Element{}}

type recipeCache struct {
	mu    sync.Mutex
	max   int64
	bytes int64
	m     map[reassemble.Hash]*list.Element // of *cachedRecipe
	lru   list.List                         // front: most recent
}

type cachedRecipe struct {
	id    reassemble.Hash
	z     []byte // the row's body
	r     *reassemble.Recipe
	bytes int64
}

func (c *recipeCache) get(id reassemble.Hash, z []byte) *reassemble.Recipe {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[id]
	if !ok || !bytes.Equal(e.Value.(*cachedRecipe).z, z) {
		return nil
	}
	c.lru.MoveToFront(e)
	return e.Value.(*cachedRecipe).r
}

func (c *recipeCache) put(id reassemble.Hash, z []byte, r *reassemble.Recipe, n int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n += int64(len(z)); n > c.max {
		return
	}
	if e, ok := c.m[id]; ok { // another row of it: the latest read stays
		x := c.lru.Remove(e).(*cachedRecipe)
		c.bytes -= x.bytes
	}
	c.m[id] = c.lru.PushFront(&cachedRecipe{id, bytes.Clone(z), r, n})
	for c.bytes += n; c.bytes > c.max; {
		e := c.lru.Back()
		x := c.lru.Remove(e).(*cachedRecipe)
		delete(c.m, x.id)
		c.bytes -= x.bytes
	}
}

// decodeRecipe decodes a recipe row. What it returns may be shared: callers do not change it.
func decodeRecipe(target, id, z []byte) (*reassemble.Recipe, error) {
	var key reassemble.Hash
	if len(id) == len(key) {
		copy(key[:], id)
		if r := decodedRecipes.get(key, z); r != nil {
			if !bytes.Equal(r.Target.ID[:], target) {
				return nil, fmt.Errorf("fsstore: recipe %x builds %s, not %x", id, r.Target.ID, target)
			}
			return r, nil
		}
	}
	b, err := zdec.DecodeAll(z, nil)
	if err != nil {
		return nil, fmt.Errorf("fsstore: recipe %x: %w", id, err)
	}
	// Stored as PutRecipe encoded it: canonical, under its ID. Rechecking both on every read
	// was half of planning's decoding (22 µs a recipe); the encoding's stability is held by
	// ops.lock and the compat fixtures.
	r, err := reassemble.DecodeStoredRecipe(b)
	if err != nil {
		return nil, fmt.Errorf("fsstore: recipe %x: %w", id, err)
	}
	if !bytes.Equal(r.Target.ID[:], target) {
		return nil, fmt.Errorf("fsstore: recipe %x builds %s, not %x", id, r.Target.ID, target)
	}
	if len(id) == len(key) {
		decodedRecipes.put(key, z, r, int64(len(b))*2) // about what decoding holds
	}
	return r, nil
}

func (s *Store) PutRecipe(r *reassemble.Recipe) (reassemble.Hash, error) {
	id, err := r.ID()
	if err != nil {
		return id, err
	}
	b, err := r.Encode()
	if err != nil {
		return id, err
	}
	// Its inputs' edges first: one whose recipe a crash left unwritten is never read (Parents).
	for _, in := range r.Inputs {
		if in.Ref == nil {
			continue
		}
		if err := s.exec(`INSERT INTO recipe_inputs VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, in.Ref.ID[:], r.Target.ID[:], id[:]); err != nil {
			return id, err
		}
	}
	// The first one stored keeps its meta.
	n, err := s.storageOnly(r.StorageOnly(), id, func() (int64, error) {
		res, err := s.db.write([]reassemble.Hash{r.Target.ID}, `INSERT INTO recipes VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, r.Target.ID[:], id[:], zenc.EncodeAll(b, nil))
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	})
	if err != nil {
		return id, err
	}
	if n == 0 {
		return id, nil
	}
	if reassemble.ListMembers([]*reassemble.Recipe{r}) == nil {
		// It changes no list: the listing is up to date if this recipe was all it lacked.
		n, err := s.db.execCount(`UPDATE listings SET size = ?, stale = 0 WHERE target = ? AND stale = 1`, r.Target.Size, r.Target.ID[:])
		if err != nil || n > 0 {
			return id, err
		}
	}
	return id, s.syncMembers(r.Target.ID)
}

// ReplaceMeta rewrites the recipe's row. Its ID and inputs do not depend on m.
func (s *Store) ReplaceMeta(target, id reassemble.Hash, m *reassemble.Meta) error {
	rs, err := s.Recipes(target)
	if err != nil {
		return err
	}
	for _, r := range rs {
		if rid, err := r.ID(); err != nil {
			return err
		} else if rid != id {
			continue
		}
		c := *r
		c.Meta = m
		b, err := c.Encode()
		if err != nil {
			return err
		}
		if _, err := s.db.write([]reassemble.Hash{target}, `UPDATE recipes SET body = ? WHERE target = ? AND id = ?`, zenc.EncodeAll(b, nil), target[:], id[:]); err != nil {
			return err
		}
		return s.syncMembers(target)
	}
	return fmt.Errorf("%w: recipe %s of %s", reassemble.ErrNotFound, id, target)
}

// memberID is what a member row holds of object h: nothing for an empty file.
func memberID(h reassemble.Hash) []byte {
	if h == (reassemble.Hash{}) {
		return []byte{}
	}
	return h[:]
}

// memberOf is the member of a row that holds b (memberID).
func memberOf(b []byte) (h reassemble.Hash, err error) {
	if len(b) > 0 {
		h, err = hashOf(b)
	}
	return h, err
}

// Forget stages hs in a temporary table so each metadata table is scanned once, not once per
// object: most are not indexed by the identity hash alone. The table is one connection's, so
// it takes a batch.
func (s *Store) Forget(hs []reassemble.Hash) error {
	if len(hs) == 0 {
		return nil
	}
	if s.db.cur() == nil {
		return s.BatchScope(func(v reassemble.Store) error { return v.Forget(hs) })
	}
	if err := s.exec(`CREATE TEMP TABLE IF NOT EXISTS gone (id BLOB PRIMARY KEY) WITHOUT ROWID`); err != nil {
		return err
	}
	defer s.exec(`DELETE FROM gone`)
	for _, h := range hs {
		if err := s.exec(`INSERT INTO gone VALUES (?) ON CONFLICT DO NOTHING`, h[:]); err != nil {
			return err
		}
	}
	if err := s.trashForgotten(); err != nil {
		return err
	}
	for _, t := range []string{"aliases", "paths", "signatures", "sig_anchors", "bands", "anchor_keys", "heads", "analyzed", "views", "chunktables"} {
		if err := s.exec(`DELETE FROM ` + t + ` WHERE id IN (SELECT id FROM gone)`); err != nil {
			return err
		}
	}
	if err := s.exec(`DELETE FROM members WHERE container IN (SELECT id FROM gone)`); err != nil {
		return err
	}
	// One whose recipes are still to be deleted has lost its rows.
	if err := s.exec(`UPDATE listings SET stale = stale + 1 WHERE target IN (SELECT id FROM gone)`); err != nil {
		return err
	}
	return s.exec(`DELETE FROM views WHERE of IN (SELECT id FROM gone)`)
}

func (s *Store) TrashRecipe(target, id reassemble.Hash, why reassemble.Reason) error {
	if err := checkReason(why); err != nil {
		return err
	}
	quiet, err := s.isStorageOnly(target, id)
	if err != nil {
		return err
	}
	n, err := s.storageOnly(quiet, id, func() (n int64, err error) {
		err = s.db.writeAll([]reassemble.Hash{target}, func(on querier, _ *batch) (int64, error) {
			n, err = trashRecipeRow(on, target, id, why)
			if err == nil && n > 0 && !quiet && why == reassemble.ReasonGC { // gone with its object
				_, err = on.ExecContext(ctx, `UPDATE news SET tidy = tidy - 1`)
			}
			return n, err
		})
		return n, err
	})
	if err != nil {
		return err
	}
	if err := s.exec(`DELETE FROM recipe_inputs WHERE target = ? AND recipe = ?`, target[:], id[:]); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	return s.syncMembers(target)
}

// errStop ends a scan its callback has had enough of.
var errStop = errors.New("fsstore: stop")

func (s *Store) MembersMatching(mq reassemble.MemberQuery, fn func(reassemble.Membership) bool) error {
	// The trigram index answers a phrase of three or more characters, case ignored; a shorter
	// one is a scan; none, the size index, largest first.
	sized, sizes := ` AND m.size >= ?`, []any{mq.MinSize}
	if mq.MaxSize >= 0 {
		sized, sizes = sized+` AND m.size <= ?`, append(sizes, mq.MaxSize)
	}
	var q string
	var args []any
	match, empty := func(string) bool { return true }, s.id.Sum(nil)
	switch {
	case mq.Sub == "":
		q = `SELECT m.container, m.path, m.member, m.size, m.flags FROM members m WHERE 1` + sized + ` ORDER BY m.size DESC`
	case utf8.RuneCountInString(mq.Sub) < 3 && !ascii(mq.Sub):
		q, match = `SELECT m.container, m.path, m.member, m.size, m.flags FROM members m WHERE 1`+sized, containsFold(mq.Sub)
	case utf8.RuneCountInString(mq.Sub) < 3:
		q, args = `SELECT m.container, m.path, m.member, m.size, m.flags FROM members m WHERE instr(lower(m.path), ?) > 0`+sized, []any{strings.ToLower(mq.Sub)}
	default:
		q, args = `SELECT m.container, m.path, m.member, m.size, m.flags FROM member_paths p JOIN members m ON m.seq = p.rowid WHERE member_paths MATCH ?`+sized, []any{`"` + strings.ReplaceAll(mq.Sub, `"`, `""`) + `"`}
	}
	args = append(args, sizes...)
	err := s.db.rows(q, args, func(rows *sql.Rows) error {
		var c, id []byte
		var m reassemble.Membership
		var flags int
		if err := rows.Scan(&c, &m.Path, &id, &m.Size, &flags); err != nil || !match(m.Path) {
			return err
		}
		var err error
		if m.Container, err = hashOf(c); err != nil {
			return err
		}
		if m.Member, err = memberOf(id); err != nil {
			return err
		}
		if flags&flagEmpty != 0 {
			m.File = empty
		}
		if !fn(m) {
			return errStop
		}
		return nil
	})
	if errors.Is(err, errStop) {
		return nil
	}
	return err
}

// MembersComplete reads every row of listings, 30 ms a million: an index of those stale would
// cost each write, and need a migration.
func (s *Store) MembersComplete() (bool, error) {
	var stale bool
	err := s.db.row(`SELECT EXISTS (SELECT 1 FROM listings WHERE stale <> 0)`, nil, &stale)
	return err == nil && !stale, err
}

func ascii(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r >= utf8.RuneSelf })
}

// containsFold matches as the trigram index does, case ignored in any script: SQLite's
// lower() knows only ASCII's.
func containsFold(sub string) func(string) bool {
	sub = strings.ToLower(sub)
	return func(s string) bool { return strings.Contains(strings.ToLower(s), sub) }
}

const membershipsOf = `SELECT container, path, size, flags & 1 FROM members WHERE member = ?`

func (s *Store) MembershipsOf(h reassemble.Hash) ([]reassemble.Membership, error) {
	var out []reassemble.Membership
	take := func(member reassemble.Hash) func(rows *sql.Rows) error {
		return func(rows *sql.Rows) error {
			var c []byte
			m := reassemble.Membership{Member: member}
			var empty bool
			if err := rows.Scan(&c, &m.Path, &m.Size, &empty); err != nil {
				return err
			}
			if empty {
				m.File = s.id.Sum(nil)
			}
			var err error
			m.Container, err = hashOf(c)
			out = append(out, m)
			return err
		}
	}
	err := s.db.rows(membershipsOf+` ORDER BY container, path`, []any{h[:]}, take(h))
	if err == nil && h == s.id.Sum(nil) {
		err = s.db.rows(membershipsOf+` AND flags & 1 ORDER BY container, path`, []any{[]byte{}}, take(reassemble.Hash{}))
	}
	return out, err
}

func (s *Store) RefsMatching(sub string, fn func(string, reassemble.Hash) bool) error {
	// As MembersMatching: the trigram index for three or more characters, else a scan.
	match := func(string) bool { return true }
	q, args := `SELECT r.name, r.id FROM ref_name_trigrams t JOIN ref_names n ON n.seq = t.rowid JOIN refs r ON r.name = n.name WHERE ref_name_trigrams MATCH ?`, []any{`"` + strings.ReplaceAll(sub, `"`, `""`) + `"`}
	switch {
	case utf8.RuneCountInString(sub) < 3 && !ascii(sub):
		q, args, match = `SELECT name, id FROM refs`, nil, containsFold(sub)
	case utf8.RuneCountInString(sub) < 3:
		q, args = `SELECT name, id FROM refs WHERE instr(lower(name), ?) > 0`, []any{strings.ToLower(sub)}
	}
	err := s.db.rows(q, args, func(rows *sql.Rows) error {
		var name string
		var b []byte
		if err := rows.Scan(&name, &b); err != nil || !match(name) {
			return err
		}
		h, err := hashOf(b)
		if err != nil {
			return err
		}
		if !fn(name, h) {
			return errStop
		}
		return nil
	})
	if errors.Is(err, errStop) {
		return nil
	}
	return err
}

// IDsWithPrefix reads the range of identity hashes the prefix covers from the members' and
// refs' indexes.
func (s *Store) IDsWithPrefix(prefix string, limit int) ([]reassemble.Hash, error) {
	lo, hi, err := reassemble.PrefixRange(prefix)
	if err != nil {
		return nil, err
	}
	var out []reassemble.Hash
	empty := s.id.Sum(nil)
	err = s.db.rows(`SELECT member FROM members WHERE member BETWEEN ?1 AND ?2 UNION SELECT id FROM refs WHERE id BETWEEN ?1 AND ?2
UNION SELECT ?4 WHERE ?4 BETWEEN ?1 AND ?2 AND EXISTS (SELECT 1 FROM members WHERE member = x'' AND flags & 1) ORDER BY 1 LIMIT ?3`, []any{lo[:], hi[:], limit, empty[:]}, func(rows *sql.Rows) error {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return err
		}
		h, err := hashOf(b)
		out = append(out, h)
		return err
	})
	return out, err
}

// Parents returns the objects with a recipe that takes h as an input.
func (s *Store) Parents(h reassemble.Hash) ([]reassemble.Hash, error) {
	return s.hashes(`SELECT DISTINCT i.target FROM recipe_inputs i JOIN recipes r ON r.target = i.target AND r.id = i.recipe WHERE i.input = ?`, h[:])
}

func (s *Store) Lookup(d reassemble.Digest) ([]reassemble.Hash, error) {
	if d.IsIdentity(s.id) {
		h, err := reassemble.ParseHash(d.Hex)
		if err != nil {
			return nil, err
		}
		sizes, recipes, err := s.LookupForPlan([]reassemble.Hash{h})
		if err != nil {
			return nil, err
		}
		size, ok := sizes[h]
		if rs := recipes[h]; !ok && len(rs) > 0 {
			size, ok = rs[0].Target.Size, true
		}
		if !ok || d.Size >= 0 && size != d.Size {
			return nil, nil
		}
		return []reassemble.Hash{h}, nil
	}
	key, err := hex.DecodeString(d.Hex)
	if err != nil {
		return nil, err
	}
	if d.Size >= 0 {
		return s.hashes(`SELECT id FROM aliases WHERE kind = ? AND digest = ? AND size = ?`, string(d.Kind), key, d.Size)
	}
	return s.hashes(`SELECT id FROM aliases WHERE kind = ? AND digest = ?`, string(d.Kind), key)
}

func (s *Store) Ref(name string) (reassemble.Hash, error) {
	var b []byte
	err := s.db.row(`SELECT id FROM refs WHERE name = ?`, []any{name}, &b)
	if errors.Is(err, sql.ErrNoRows) {
		return reassemble.Hash{}, fmt.Errorf("%w: ref %s", reassemble.ErrNotFound, name)
	}
	if err != nil {
		return reassemble.Hash{}, err
	}
	return hashOf(b)
}

func (s *Store) Refs() (map[string]reassemble.Hash, error) { return s.RefsWithPrefix("") }

func (s *Store) RefsOf(h reassemble.Hash) ([]string, error) {
	var out []string
	err := s.db.rows(`SELECT name FROM refs WHERE id = ? ORDER BY name`, []any{h[:]}, func(rows *sql.Rows) error {
		var name string
		err := rows.Scan(&name)
		out = append(out, name)
		return err
	})
	return out, err
}

// prefixEnd is the least name past every name starting with prefix: prefix with its last
// byte below 0xff raised by one, or "" for no bound.
func prefixEnd(prefix string) string {
	end := []byte(prefix)
	for len(end) > 0 && end[len(end)-1] == 0xff {
		end = end[:len(end)-1]
	}
	if len(end) == 0 {
		return ""
	}
	end[len(end)-1]++
	return string(end)
}

// RefChildren lists the ref names under prefix one level down, split on "/": the elements
// that have refs below them, and the refs named prefix + an element. It skips each
// directory's refs by the name index, a seek a child, so a prefix holding many refs in few
// directories costs little.
func (s *Store) RefChildren(prefix string) (dirs []string, refs map[string]reassemble.Hash, err error) {
	refs = map[string]reassemble.Hash{}
	q, end := `SELECT name, id FROM refs WHERE name >= ?`, prefixEnd(prefix)
	if end != "" {
		q += ` AND name < ?`
	}
	q += ` ORDER BY name LIMIT 1`
	err = s.db.read(nil, func(on querier) error {
		for from := prefix; ; {
			args := []any{from}
			if end != "" {
				args = append(args, end)
			}
			var name string
			var b []byte
			switch err := on.QueryRowContext(ctx, q, args...).Scan(&name, &b); {
			case errors.Is(err, sql.ErrNoRows):
				return nil
			case err != nil:
				return err
			}
			if el, _, isDir := strings.Cut(name[len(prefix):], "/"); isDir {
				dirs = append(dirs, el)
				from = prefix + el + "0" // past el + "/": '0' follows '/'
				continue
			}
			h, err := hashOf(b)
			if err != nil {
				return err
			}
			refs[name] = h
			from = name + "\x00"
		}
	})
	return dirs, refs, err
}

// RefsWithPrefix is a range scan of the name index: [prefix, prefixEnd(prefix)), as LIKE
// would need escaping and may not use the index.
func (s *Store) RefsWithPrefix(prefix string) (map[string]reassemble.Hash, error) {
	q, args := `SELECT name, id FROM refs`, []any(nil)
	if prefix != "" {
		q, args = q+` WHERE name >= ?`, []any{prefix}
		if end := prefixEnd(prefix); end != "" {
			q, args = q+` AND name < ?`, append(args, end)
		}
	}
	out := map[string]reassemble.Hash{}
	err := s.db.rows(q, args, func(rows *sql.Rows) error {
		var name string
		var b []byte
		err := rows.Scan(&name, &b)
		if err == nil {
			out[name], err = hashOf(b)
		}
		return err
	})
	return out, err
}
