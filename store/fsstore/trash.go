package fsstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/killpoint"
	"github.com/W-Floyd/go-reassemble/internal/purge"
)

// trashSchema holds what was deleted until it is purged. An object may be there many times:
// each deletion is a row, and a large blob's a file under trash/, named so that it can be
// told without its row, by a store.db from before it was deleted.
const trashSchema = `
CREATE TABLE IF NOT EXISTS trash (seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, object BLOB NOT NULL, recipe BLOB, size INTEGER NOT NULL, stored INTEGER, zstd INTEGER NOT NULL, why TEXT NOT NULL, wall INTEGER NOT NULL, aged INTEGER NOT NULL, file TEXT, moved INTEGER NOT NULL, data BLOB); -- file: under trash/, but in blobs/ until moved; data last, which scans skip
CREATE INDEX IF NOT EXISTS trash_object ON trash (object);
CREATE INDEX IF NOT EXISTS trash_unmoved ON trash (seq) WHERE moved = 0;
CREATE INDEX IF NOT EXISTS trash_totals ON trash (kind, size, stored, wall); -- small blobs' data is in their rows, which totals would read past
CREATE TABLE IF NOT EXISTS destroying (id BLOB NOT NULL, zstd INTEGER NOT NULL, PRIMARY KEY (id, zstd)) WITHOUT ROWID; -- files under blobs/ to unlink (settleFiles)
`

const trashDir = "trash"

func (s *Store) trashPath(file string) string { return filepath.Join(s.dir, trashDir, file) }

// form is one of the two files a blob can be.
type form struct {
	h    reassemble.Hash
	zstd bool
}

// trashName is a new name under trash/ for f: two deletions of it have two.
func trashName(f form, wall int64, why reassemble.Reason) string {
	hex := f.h.String()
	name := fmt.Sprintf("%s.%d.%08x.%s", hex, wall, rand.Uint32(), why)
	if f.zstd {
		name += zstSuffix
	}
	return filepath.Join(hex[:2], name)
}

func checkReason(why reassemble.Reason) error {
	if why == "" || strings.Trim(string(why), "abcdefghijklmnopqrstuvwxyz") != "" {
		return fmt.Errorf("fsstore: bad reason to delete: %q", why)
	}
	return nil
}

// trashStamp is tick, but for one within the last second, which is near enough: a sweep
// deletes thousands of rows a second.
func trashStamp(on querier) (aged, wall int64, err error) {
	var seen int64
	if err := on.QueryRowContext(ctx, `SELECT aged, seen FROM clock`).Scan(&aged, &seen); err != nil {
		return 0, 0, err
	}
	if wall = wallNow().UnixNano(); wall >= seen && wall-seen < int64(time.Second) {
		return aged, wall, nil
	}
	return tick(on)
}

// trashBlobRow puts a deleted row of blobs in trash, returning its file's name there.
func trashBlobRow(on querier, h reassemble.Hash, row blobRow, why reassemble.Reason, moved bool) (string, error) {
	aged, wall, err := trashStamp(on)
	if err != nil {
		return "", err
	}
	var file any
	name := ""
	if row.file {
		name = trashName(form{h, row.zstd}, wall, why)
		file = name
	}
	_, err = on.ExecContext(ctx, `INSERT INTO trash (kind, object, size, stored, zstd, why, wall, aged, file, moved, data) VALUES ('blob', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h[:], row.size, row.stored, row.zstd, string(why), wall, aged, file, moved || !row.file, row.bytes())
	return name, err
}

// blobRow is a row of blobs.
type blobRow struct {
	size   int64
	zstd   bool
	file   bool
	data   []byte // if not a file
	stored sql.NullInt64
}

// bytes is r's data column: an empty blob's too is not NULL, which says it is a file.
func (r blobRow) bytes() any {
	if r.file {
		return nil
	}
	return append([]byte{}, r.data...)
}

// takeBlobRow deletes h's row, ok false if there is none.
func takeBlobRow(on querier, h reassemble.Hash) (r blobRow, ok bool, err error) {
	err = on.QueryRowContext(ctx, `DELETE FROM blobs WHERE id = ? RETURNING size, zstd, data IS NULL, data, stored`, h[:]).Scan(&r.size, &r.zstd, &r.file, &r.data, &r.stored)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

func (s *Store) TrashBlob(h reassemble.Hash, why reassemble.Reason) error {
	if err := checkReason(why); err != nil {
		return err
	}
	return s.deleteBlob(h, func(on querier, row blobRow) error {
		_, err := trashBlobRow(on, h, row, why, false)
		return err
	})
}

// DestroyProven deletes h's bytes for good: they were kept only to prove the recipe that has
// just built them.
func (s *Store) DestroyProven(p purge.Permit, h reassemble.Hash) error {
	p.Check()
	return s.deleteBlob(h, func(on querier, row blobRow) error {
		if !row.file {
			return nil
		}
		return destroyLater(on, form{h, row.zstd})
	})
}

// destroyLater records that f's file is to go, once this is durable: kept only in memory, it
// was forgotten whenever a reader held back the checkpoint, and the file left for good.
func destroyLater(on querier, f form) error {
	_, err := on.ExecContext(ctx, `INSERT OR IGNORE INTO destroying (id, zstd) VALUES (?, ?)`, f.h[:], f.zstd)
	return err
}

// deleteBlob deletes h's row and calls put with it, which says where its file goes once that is
// durable: to trash, or nowhere (destroyLater).
func (s *Store) deleteBlob(h reassemble.Hash, put func(querier, blobRow) error) error {
	var alone, file bool
	err := s.db.writeAll([]reassemble.Hash{h}, func(on querier, b *batch) (int64, error) {
		row, ok, err := takeBlobRow(on, h)
		if err != nil || !ok {
			return 0, err
		}
		if err := put(on, row); err != nil {
			return 0, err
		}
		if alone, file = b == nil, row.file; b != nil && file {
			b.deferFiles()
		}
		return 1, nil
	})
	if err != nil || !alone || !file {
		return err
	}
	return s.settleFiles()
}

// deferFiles has the batch's end settle the files of rows it deleted. stmtMu is held, which
// the batch's end waits for.
func (b *batch) deferFiles() {
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	b.files = true
}

// settleInBackground settles files every checkpointEvery: those of a batch still open, whose
// end could be hours away, and those a reader held back when last tried.
func (s *Store) settleInBackground() {
	defer s.db.bg.Done()
	t := time.NewTicker(checkpointEvery)
	defer t.Stop()
	for {
		select {
		case <-s.db.stop:
			return
		case <-t.C:
			s.settleFiles() // failed, it is tried again
		}
	}
}

// settleFiles moves the files of blobs in trash there, and unlinks those to be destroyed,
// whoever deleted them, once the deletions of their rows are durable.
func (s *Store) settleFiles() error {
	// Before the checkpoint, which makes these durable, and none after.
	var seqs []int64
	if err := scanRows(s.db.rd, `SELECT seq FROM trash WHERE moved = 0 ORDER BY seq`, nil, func(rows *sql.Rows) error {
		var n int64
		err := rows.Scan(&n)
		seqs = append(seqs, n)
		return err
	}); err != nil {
		return err
	}
	var destroy []form
	if err := scanRows(s.db.rd, `SELECT id, zstd FROM destroying`, nil, func(rows *sql.Rows) error {
		var b []byte
		var f form
		err := rows.Scan(&b, &f.zstd)
		if err == nil {
			f.h, err = hashOf(b)
		}
		destroy = append(destroy, f)
		return err
	}); err != nil || len(seqs)+len(destroy) == 0 {
		return err
	}
	// A checkpoint syncs the log first: with synchronous=NORMAL, a commit alone is not
	// yet durable. One another process's reader holds back is not complete, and the files
	// stay where they are, for the next to settle.
	var busy, logged, done int
	s.db.ckMu.Lock()
	err := s.db.rowMain(`PRAGMA wal_checkpoint(PASSIVE)`, nil, &busy, &logged, &done)
	s.db.ckMu.Unlock()
	if err != nil {
		return err
	}
	if busy != 0 || done < logged {
		return nil
	}
	for c := range slices.Chunk(seqs, 256) { // other writers get in between
		if err := s.db.alone(func(on querier) error { return s.moveFiles(on, c) }); err != nil {
			return err
		}
	}
	for c := range slices.Chunk(destroy, 256) {
		if err := s.db.alone(func(on querier) error {
			for _, f := range c {
				if err := s.destroyRowless(on, f); err != nil {
					return err
				}
				if _, err := on.ExecContext(ctx, `DELETE FROM destroying WHERE id = ? AND zstd = ?`, f.h[:], f.zstd); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// moveFiles moves the files of the rows of trash seqs there, unless they are already. The
// write lock is held, as by place: a blob stored again meanwhile keeps its file.
func (s *Store) moveFiles(on querier, seqs []int64) error {
	dirs := map[string]bool{}
	for _, seq := range seqs {
		var object []byte
		var f form
		var file string
		err := on.QueryRowContext(ctx, `SELECT object, zstd, file FROM trash WHERE seq = ? AND moved = 0`, seq).Scan(&object, &f.zstd, &file)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		} else if err != nil {
			return err
		}
		if f.h, err = hashOf(object); err != nil {
			return err
		}
		live, err := liveFile(on, f)
		if err != nil {
			return err
		}
		if err := s.toTrash(f, file, live != nil, dirs); err != nil {
			return err
		}
	}
	if err := syncDirs(dirs); err != nil {
		return err
	}
	for _, seq := range seqs {
		if _, err := on.ExecContext(ctx, `UPDATE trash SET moved = 1 WHERE seq = ?`, seq); err != nil {
			return err
		}
	}
	return nil
}

// liveFile is the row of blobs whose bytes are file f, if any.
func liveFile(on querier, f form) (*blobRow, error) {
	r := blobRow{zstd: f.zstd, file: true}
	err := on.QueryRowContext(ctx, `SELECT size, stored FROM blobs WHERE id = ? AND zstd = ? AND data IS NULL`, f.h[:], f.zstd).Scan(&r.size, &r.stored)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &r, err
}

// toTrash makes f's file the one named file under trash/, leaving it in place too if keep is
// set. One there already is it, moved before a crash. dirs gets what to sync.
func (s *Store) toTrash(f form, file string, keep bool, dirs map[string]bool) error {
	from, to := s.filePath(f.h, f.zstd), s.trashPath(file)
	if _, err := os.Lstat(to); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, err := os.Stat(filepath.Dir(to)); err != nil {
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			return err
		}
		dirs[filepath.Dir(filepath.Dir(to))], dirs[s.dir] = true, true
	}
	var err error
	if keep {
		if err = os.Link(from, to); err != nil && !errors.Is(err, fs.ErrNotExist) {
			err = s.copyFile(from, to) // a filesystem without links
		}
	} else {
		err = os.Rename(from, to)
	}
	if errors.Is(err, fs.ErrNotExist) { // lost before it was deleted
		return nil
	} else if err != nil {
		return err
	}
	killpoint.Here()
	dirs[filepath.Dir(from)], dirs[filepath.Dir(to)] = true, true
	return nil
}

func (s *Store) copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := createTemp(s.TempDir(), "trash-*")
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(out.Name(), to)
	}
	if err != nil {
		os.Remove(out.Name())
	}
	return err
}

func syncDirs(dirs map[string]bool) error {
	if len(dirs) == 0 {
		return nil
	}
	var y syncer
	for d := range dirs {
		if err := y.sync(d); err != nil {
			return err
		}
	}
	return y.flush()
}

// destroyRowless unlinks f's file under blobs/, unless it is a blob's again, or a blob's in
// trash that has yet to move. The write lock is held.
func (s *Store) destroyRowless(on querier, f form) error {
	live, err := liveFile(on, f)
	if err != nil || live != nil {
		return err
	}
	var n int
	if err := on.QueryRowContext(ctx, `SELECT count(*) FROM trash WHERE moved = 0 AND object = ? AND zstd = ?`, f.h[:], f.zstd).Scan(&n); err != nil || n > 0 {
		return err
	}
	return destroyFile(s.filePath(f.h, f.zstd))
}

// destroyFile is the one place that unlinks a file under blobs/ or trash/.
func destroyFile(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	killpoint.Here()
	return nil
}

// place renames the file at src into place as the blob d, compressed or not, and records it,
// in one hold of the write lock, as moveFiles takes a file for trash. What is there already is
// a blob's deleted a moment ago, which trash is to have too, or one damaged.
func (s *Store) place(src string, z bool, d reassemble.Digests) error {
	f := form{d.ID, z}
	dst := s.filePath(d.ID, z)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.Chmod(src, 0o444); err != nil {
		return err
	}
	// Before the lock: a sync takes as long as hundreds of rows. Past the device's cache it goes
	// with its name.
	var early syncer
	if err := early.sync(src); err != nil {
		return err
	}
	return s.db.writeAll([]reassemble.Hash{d.ID}, func(on querier, b *batch) (int64, error) {
		live, err := liveFile(on, f)
		if err != nil {
			return 0, err
		}
		if live != nil {
			if whole, err := s.wholeFile(d.ID, z, live.stored); err != nil || whole {
				return 0, err // stored since AdoptBlob looked
			}
		}
		_, err = os.Lstat(dst)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return 0, err
		}
		there := err == nil
		if there {
			dirs := map[string]bool{}
			if there, err = s.vacate(on, f, live, dirs); err != nil {
				return 0, err
			}
			if err := syncDirs(dirs); err != nil {
				return 0, err
			}
		}
		owed := unsynced{files: []string{dst}}
		if !there {
			owed = unsynced{dirs: []string{filepath.Dir(dst)}}
			if err := os.Rename(src, dst); err != nil {
				return 0, err
			}
			killpoint.Here()
		}
		fi, err := os.Stat(dst)
		if err != nil {
			return 0, err
		}
		// The row commits only once the file is durable (a batch syncs before committing).
		if b != nil {
			b.deferSync(owed)
		} else if err := owed.sync(); err != nil {
			return 0, err
		}
		return replaceRow(on, d.ID, blobRow{size: d.Size, zstd: z, file: true, stored: sql.NullInt64{Int64: fi.Size(), Valid: true}})
	})
}

// vacate gives trash the file at f's place, and reports whether it may stay there too: it is
// whole. live is the row whose file it is, if any.
func (s *Store) vacate(on querier, f form, live *blobRow, dirs map[string]bool) (stays bool, err error) {
	ok, err := s.fileIs(s.filePath(f.h, f.zstd), f)
	if err != nil {
		return false, err
	}
	var files []string // of rows waiting for it
	if err := scanRows(on, `SELECT file FROM trash WHERE moved = 0 AND object = ? AND zstd = ?`, []any{f.h[:], f.zstd}, func(rows *sql.Rows) error {
		var file string
		err := rows.Scan(&file)
		if err == nil {
			if _, serr := os.Lstat(s.trashPath(file)); serr == nil {
				return nil // it has its own: one being restored (restoreBlob)
			}
		}
		files = append(files, file)
		return err
	}); err != nil {
		return false, err
	}
	for i, file := range files {
		if err := s.toTrash(f, file, ok || i < len(files)-1, dirs); err != nil {
			return false, err
		}
	}
	if _, err := on.ExecContext(ctx, `UPDATE trash SET moved = 1 WHERE moved = 0 AND object = ? AND zstd = ?`, f.h[:], f.zstd); err != nil {
		return false, err
	}
	if ok || len(files) > 0 {
		return ok, nil
	}
	row := blobRow{zstd: f.zstd, file: true}
	if live != nil {
		row.size = live.size
	}
	if fi, err := os.Stat(s.filePath(f.h, f.zstd)); err == nil {
		row.stored = sql.NullInt64{Int64: fi.Size(), Valid: true}
	}
	file, err := trashBlobRow(on, f.h, row, reassemble.ReasonReplaced, true)
	if err != nil {
		return false, err
	}
	return false, s.toTrash(f, file, false, dirs)
}

// fileIs reports whether the file at p, as it is on disk, is blob f.h, whole.
func (s *Store) fileIs(p string, f form) (bool, error) {
	b, err := openForm(p, f.zstd)
	if errors.Is(err, fs.ErrNotExist) {
		return false, err
	} else if err != nil {
		return false, nil // no such file as it wrote
	}
	b = fresh(b)
	defer b.Close()
	dg := s.id.New()
	if _, err := io.CopyBuffer(dg, struct{ io.Reader }{io.NewSectionReader(b, 0, b.Size())}, make([]byte, 1<<20)); err != nil {
		return false, nil
	}
	return string(dg.Sum(nil)) == string(f.h[:]), nil
}

// replaceRow makes row h's, returning how many rows it changed. A row there is of a damaged
// blob: deleted and not updated, so that the triggers count it.
func replaceRow(on querier, h reassemble.Hash, row blobRow) (int64, error) {
	res, err := on.ExecContext(ctx, `DELETE FROM blobs WHERE id = ?`, h[:])
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	_, err = on.ExecContext(ctx, `INSERT INTO blobs (id, size, zstd, data, stored) VALUES (?, ?, ?, ?, ?)`, h[:], row.size, row.zstd, row.bytes(), row.stored)
	return n + 1, err
}

// adoptSmall stores data as the blob d, in its row.
func (s *Store) adoptSmall(data []byte, d reassemble.Digests) error {
	if data == nil {
		data = []byte{} // nil binds as NULL
	}
	z := false
	if c := zenc.EncodeAll(data, nil); len(data) > 0 && float64(len(c)) <= (1-minSaving)*float64(len(data)) {
		data, z = c, true
	}
	return s.db.writeAll([]reassemble.Hash{d.ID}, func(on querier, _ *batch) (int64, error) {
		if ok, err := s.storedBlob(on, d.ID); err != nil || ok {
			return 0, err // stored since AdoptBlob looked
		}
		return replaceRow(on, d.ID, blobRow{size: d.Size, zstd: z, data: data, stored: sql.NullInt64{Int64: int64(len(data)), Valid: true}})
	})
}

// trashRecipeRow deletes target's recipe id, putting it in trash, and returns how many rows
// of recipes that changed.
func trashRecipeRow(on querier, target, id reassemble.Hash, why reassemble.Reason) (int64, error) {
	var body []byte
	err := on.QueryRowContext(ctx, `DELETE FROM recipes WHERE target = ? AND id = ? RETURNING body`, target[:], id[:]).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	aged, wall, err := trashStamp(on)
	if err != nil {
		return 0, err
	}
	_, err = on.ExecContext(ctx, `INSERT INTO trash (kind, object, recipe, size, stored, zstd, why, wall, aged, moved, data) VALUES ('recipe', ?, ?, 0, ?, 1, ?, ?, ?, 1, ?)`,
		target[:], id[:], len(body), string(why), wall, aged, body)
	return 1, err
}

// trashForgotten puts the views and paths of the objects staged in gone in trash, a row an
// object: unlike the rest of what Forget deletes, neither can be computed again, and GC
// follows views.
func (s *Store) trashForgotten() error {
	return s.db.writeAll(nil, func(on querier, _ *batch) (int64, error) {
		aged, wall, err := trashStamp(on)
		if err != nil {
			return 0, err
		}
		for _, q := range []string{
			`INSERT INTO trash (kind, object, size, stored, zstd, why, wall, aged, moved, data) SELECT 'paths', id, 0, 0, 0, ?1, ?2, ?3, 1, json_group_array(key) FROM paths WHERE id IN (SELECT id FROM gone) GROUP BY id`,
			`INSERT INTO trash (kind, object, size, stored, zstd, why, wall, aged, moved, data) SELECT 'views', CASE WHEN of IN (SELECT id FROM gone) THEN of ELSE id END AS o, 0, 0, 0, ?1, ?2, ?3, 1, json_group_array(json_array(hex(of), hex(id), name, by)) FROM views WHERE of IN (SELECT id FROM gone) OR id IN (SELECT id FROM gone) GROUP BY o`,
		} {
			if _, err := on.ExecContext(ctx, q, string(reassemble.ReasonGC), wall, aged); err != nil {
				return 0, err
			}
		}
		return 0, nil
	})
}

func (s *Store) Trash(ctx context.Context, fn func(reassemble.Trashed) error) error {
	return s.db.read(nil, func(on querier) error {
		now, keep, err := storeTime(on)
		if err != nil {
			return err
		}
		return scanRowsCtx(ctx, on, `SELECT seq, kind, object, recipe, size, coalesce(stored, size), why, wall, aged FROM trash ORDER BY seq`, nil, func(rows *sql.Rows) error {
			var t reassemble.Trashed
			var object, recipe []byte
			var kind, why string
			var wall, aged int64
			err := rows.Scan(&t.Seq, &kind, &object, &recipe, &t.Size, &t.Stored, &why, &wall, &aged)
			if err == nil {
				t.Object, err = hashOf(object)
			}
			if err == nil && recipe != nil {
				t.Recipe, err = hashOf(recipe)
			}
			if err != nil {
				return err
			}
			t.Kind, t.Why, t.At, t.Age, t.Expired = reassemble.TrashKind(kind), reassemble.Reason(why), time.Unix(0, wall), time.Duration(now-aged), now-aged >= int64(keep)
			return fn(t)
		})
	})
}

const trashTotals = `SELECT count(CASE kind WHEN 'blob' THEN 1 END), count(CASE kind WHEN 'recipe' THEN 1 END), coalesce(sum(size), 0), coalesce(sum(coalesce(stored, size)), 0), min(wall) FROM trash`

func (s *Store) TrashTotals() (reassemble.TrashTotals, error) {
	var t reassemble.TrashTotals
	var oldest sql.NullInt64
	err := s.db.row(trashTotals, nil,
		&t.Blobs, &t.Recipes, &t.Bytes, &t.Stored, &oldest)
	if oldest.Valid {
		t.Oldest = time.Unix(0, oldest.Int64)
	}
	return t, err
}
