package fsstore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/killpoint"
)

// Restore is reassemble.Store's. A crash in the middle of a large blob's leaves its file in
// one place or the other and its row in trash, as of a file yet to move there: done again, it
// is found in either.
func (s *Store) Restore(seq int64) (bool, error) {
	var kind string
	var object, recipe, data []byte
	r := blobRow{}
	var file sql.NullString
	err := s.db.row(`SELECT kind, object, recipe, size, stored, zstd, file, data FROM trash WHERE seq = ?`, []any{seq}, &kind, &object, &recipe, &r.size, &r.stored, &r.zstd, &file, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("%w: entry %d of trash", reassemble.ErrNotFound, seq)
	} else if err != nil {
		return false, err
	}
	h, err := hashOf(object)
	if err != nil {
		return false, err
	}
	switch reassemble.TrashKind(kind) {
	case reassemble.TrashedBlob:
		r.file, r.data = file.Valid, data
		return s.restoreBlob(seq, h, r, file.String)
	case reassemble.TrashedRecipe:
		return s.restoreRecipe(seq, h, recipe, data)
	case reassemble.TrashedPaths:
		var keys []string
		if err := json.Unmarshal(data, &keys); err != nil {
			return false, fmt.Errorf("%w: paths of %s in trash: %w", reassemble.ErrDamaged, h, err)
		}
		return s.restoreRows(seq, func(v *Store) error {
			for _, k := range keys {
				if err := v.AddPath(k, h); err != nil {
					return err
				}
			}
			return nil
		})
	case reassemble.TrashedViews:
		var rows [][4]string
		if err := json.Unmarshal(data, &rows); err != nil {
			return false, fmt.Errorf("%w: views of %s in trash: %w", reassemble.ErrDamaged, h, err)
		}
		return s.restoreRows(seq, func(v *Store) error {
			for _, r := range rows {
				of, err1 := reassemble.ParseHash(strings.ToLower(r[0]))
				id, err2 := reassemble.ParseHash(strings.ToLower(r[1]))
				if err := errors.Join(err1, err2); err != nil {
					return err
				}
				if err := v.AddView(reassemble.View{Of: of, ID: id, Name: r[2], By: r[3]}); err != nil {
					return err
				}
			}
			return nil
		})
	}
	return false, fmt.Errorf("fsstore: entry %d of trash is of kind %q", seq, kind)
}

// restoreRows runs put and takes seq out of trash, together.
func (s *Store) restoreRows(seq int64, put func(*Store) error) (bool, error) {
	err := s.BatchScope(func(v reassemble.Store) error {
		vs := v.(*Store)
		if err := put(vs); err != nil {
			return err
		}
		return vs.db.writeAll(nil, func(on querier, _ *batch) (int64, error) { return 0, untrash(on, seq) })
	})
	return err == nil, err
}

// untrash takes seq out of trash: what it holds is stored again.
func untrash(on querier, seq int64) error {
	_, err := on.ExecContext(ctx, `DELETE FROM trash WHERE seq = ?`, seq)
	return err
}

func (s *Store) restoreRecipe(seq int64, target reassemble.Hash, id, z []byte) (bool, error) {
	damaged := func(err error) error {
		return fmt.Errorf("%w: recipe %x of %s in trash: %w", reassemble.ErrDamaged, id, target, err)
	}
	b, err := zdec.DecodeAll(z, nil)
	if err != nil {
		return false, damaged(err)
	}
	r, err := reassemble.DecodeRecipe(b)
	if err != nil {
		return false, damaged(err)
	}
	if rid, err := r.ID(); err != nil || string(rid[:]) != string(id) || r.Target.ID != target {
		return false, damaged(errors.Join(errors.New("it is another"), err))
	}
	var n int
	if err := s.db.row(`SELECT count(*) FROM recipes WHERE target = ? AND id = ?`, []any{target[:], id}, &n); err != nil || n > 0 {
		return false, err
	}
	return s.restoreRows(seq, func(v *Store) error { _, err := v.PutRecipe(r); return err })
}

// trashedAt is where the file of a row of trash is: under trash/, or in blobs/ if it has not
// moved yet, or a crash cut a Restore short.
func (s *Store) trashedAt(f form, file string) (string, error) {
	p := s.trashPath(file)
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return s.filePath(f.h, f.zstd), nil
	} else if err != nil {
		return "", err
	}
	return p, nil
}

// InTrash is reassemble.TrashReader's.
func (s *Store) InTrash(h reassemble.Hash, size int64) (in bool, err error) {
	err = s.db.row(`SELECT EXISTS (SELECT 1 FROM trash WHERE `+goodTrash+` AND size = ?)`, []any{h[:], size}, &in)
	return in, err
}

// goodTrash picks the entries of an object whose bytes are its own.
const goodTrash = `object = ? AND kind = 'blob' AND why NOT IN ('` + string(reassemble.ReasonDamaged) + `', '` + string(reassemble.ReasonReplaced) + `')`

// OpenTrashed is reassemble.TrashReader's: the blob in one of its entries whose file is there, one
// not compressed before one that is.
func (s *Store) OpenTrashed(h reassemble.Hash) (reassemble.Blob, error) {
	type entry struct {
		z    bool
		file sql.NullString
		data []byte
	}
	var es []entry
	if err := s.db.rows(`SELECT zstd, file, data FROM trash WHERE `+goodTrash+` ORDER BY zstd, seq DESC`, []any{h[:]}, func(rows *sql.Rows) error {
		var e entry
		err := rows.Scan(&e.z, &e.file, &e.data)
		es = append(es, e)
		return err
	}); err != nil {
		return nil, err
	}
	for _, e := range es {
		if !e.file.Valid {
			if e.z {
				var err error
				if e.data, err = zdec.DecodeAll(e.data, nil); err != nil {
					return nil, fmt.Errorf("fsstore: blob %s in trash: %w", h, err)
				}
			}
			return smallBlob{bytes.NewReader(e.data)}, nil
		}
		// One yet to move from blobs/ is passed over: it is about to.
		b, err := openForm(s.trashPath(e.file.String), e.z)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		return b, err
	}
	return nil, fmt.Errorf("%w: blob %s in trash", reassemble.ErrNotFound, h)
}

func (s *Store) blobRow(on querier, h reassemble.Hash) (*blobRow, error) {
	var r blobRow
	err := on.QueryRowContext(ctx, `SELECT size, zstd, data IS NULL, data, stored FROM blobs WHERE id = ?`, h[:]).Scan(&r.size, &r.zstd, &r.file, &r.data, &r.stored)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &r, err
}

// isWhole reports whether r, its file at p if it is one, has the bytes of h.
func (s *Store) isWhole(h reassemble.Hash, r blobRow, p string) (bool, error) {
	if r.file {
		ok, err := s.fileIs(p, form{h, r.zstd})
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return ok, err
	}
	b := r.data
	if r.zstd {
		var err error
		if b, err = zdec.DecodeAll(b, nil); err != nil {
			return false, nil
		}
	}
	return s.id.Sum(b) == h, nil
}

// wholeInTrash is isWhole of row seq of trash, whose file may move there meanwhile, or out
// of it with the row.
func (s *Store) wholeInTrash(seq int64, f form, r blobRow, file string) (bool, error) {
	at := ""
	for {
		was := at
		if r.file {
			var err error
			if at, err = s.trashedAt(f, file); err != nil || at == was {
				return false, err // where it was when it was found not to be
			}
		}
		if ok, err := s.isWhole(f.h, r, at); err != nil || ok || !r.file {
			return ok, err
		}
		var n int
		if err := s.db.row(`SELECT count(*) FROM trash WHERE seq = ?`, []any{seq}, &n); err != nil {
			return false, err
		} else if n == 0 {
			return false, fmt.Errorf("%w: entry %d of trash", reassemble.ErrNotFound, seq)
		}
	}
}

func (s *Store) restoreBlob(seq int64, h reassemble.Hash, r blobRow, file string) (bool, error) {
	var was *blobRow
	if err := s.db.read([]reassemble.Hash{h}, func(on querier) (err error) {
		was, err = s.blobRow(on, h)
		return err
	}); err != nil {
		return false, err
	}
	if was != nil {
		if ok, err := s.isWhole(h, *was, s.filePath(h, was.zstd)); err != nil || ok {
			return false, err
		}
	}
	f := form{h, r.zstd}
	if ok, err := s.wholeInTrash(seq, f, r, file); err != nil {
		return false, err
	} else if !ok {
		return false, fmt.Errorf("%w: blob %s in trash", reassemble.ErrDamaged, h)
	}
	done, again := false, false
	put := func(on querier, b *batch) (int64, error) {
		done, again = false, false
		var moved bool
		if err := on.QueryRowContext(ctx, `SELECT moved FROM trash WHERE seq = ?`, seq).Scan(&moved); errors.Is(err, sql.ErrNoRows) {
			return 0, nil // another process has
		} else if err != nil {
			return 0, err
		}
		if r.file && moved && b == nil {
			// Committed before the file leaves trash: if this dies before its own commit, the
			// next to settle files puts it back, or in two places if it is a blob's by then.
			again = true
			_, err := on.ExecContext(ctx, `UPDATE trash SET moved = 0 WHERE seq = ?`, seq)
			return 0, err
		}
		live, err := s.blobRow(on, h)
		if err != nil {
			return 0, err
		}
		if live != nil && (was == nil || live.zstd != was.zstd || live.file != was.file || live.stored != was.stored) {
			return 0, nil // stored since
		}
		dirs := map[string]bool{}
		if live != nil {
			if stays, err := s.evict(on, h, live, dirs); err != nil || stays {
				return 0, err
			}
		}
		kept := false // the entry, a copy more
		if r.file {
			if kept, err = s.untrashFile(on, f, file, dirs); err != nil {
				return 0, err
			}
			b, err := openForm(s.filePath(h, r.zstd), r.zstd)
			if err != nil {
				return 0, err
			}
			r.size = b.Size() // unknown of one found by its name
			b.Close()
			fi, err := os.Stat(s.filePath(h, r.zstd))
			if err != nil {
				return 0, err
			}
			r.stored = sql.NullInt64{Int64: fi.Size(), Valid: true}
		}
		if err := syncDirs(dirs); err != nil {
			return 0, err
		}
		if !kept {
			if err := untrash(on, seq); err != nil {
				return 0, err
			}
		}
		done = true
		return replaceRow(on, h, r)
	}
	for {
		if err := s.db.writeAll([]reassemble.Hash{h}, put); err != nil || !again {
			return done && err == nil, err
		}
	}
}

// evict gives trash the bytes of live, h's damaged row, which is about to be replaced; stays
// if they are whole after all.
func (s *Store) evict(on querier, h reassemble.Hash, live *blobRow, dirs map[string]bool) (stays bool, err error) {
	if !live.file {
		_, err := trashBlobRow(on, h, *live, reassemble.ReasonReplaced, true)
		return false, err
	}
	stays, err = s.vacate(on, form{h, live.zstd}, live, dirs)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return stays, err
}

// untrashFile moves f's file, called file in trash, back to its place. A whole one there
// already stays, and then so does that in trash. The write lock is held.
func (s *Store) untrashFile(on querier, f form, file string, dirs map[string]bool) (kept bool, err error) {
	from, err := s.trashedAt(f, file)
	to := s.filePath(f.h, f.zstd)
	if err != nil || from == to {
		return false, err
	}
	if _, err := os.Lstat(to); err == nil {
		if stays, err := s.vacate(on, f, nil, dirs); err != nil || stays {
			return stays, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return false, err
	}
	if err := os.Rename(from, to); err != nil {
		return false, err
	}
	killpoint.Here()
	dirs[filepath.Dir(from)], dirs[filepath.Dir(to)], dirs[filepath.Dir(filepath.Dir(to))] = true, true, true
	return false, nil
}

// parseTrashName is what trashName was given.
func parseTrashName(name string) (f form, wall int64, why reassemble.Reason, ok bool) {
	name, f.zstd = strings.CutSuffix(filepath.Base(name), zstSuffix)
	p := strings.Split(name, ".")
	if len(p) != 4 || checkReason(reassemble.Reason(p[3])) != nil {
		return f, 0, "", false
	}
	b, err := hex.DecodeString(p[0])
	if err != nil || len(b) != len(f.h) {
		return f, 0, "", false
	}
	copy(f.h[:], b)
	wall, err = strconv.ParseInt(p[1], 10, 64)
	return f, wall, reassemble.Reason(p[3]), err == nil
}

// FindTrash gives each file under trash/ that has no row one: a store.db from before its
// deletion was put back, or the deletion was rolled back. Its retention starts again.
func (s *Store) FindTrash(ctx context.Context) (int, error) {
	if err := s.settleFiles(); err != nil {
		return 0, err
	}
	known := map[string]bool{}
	list := func(on querier) error {
		return scanRowsCtx(ctx, on, `SELECT file FROM trash WHERE file IS NOT NULL`, nil, func(rows *sql.Rows) error {
			var f string
			err := rows.Scan(&f)
			known[f] = true
			return err
		})
	}
	// The names first: a file is moved after its row commits, so one listed has a row by the
	// time they are read, unless its batch is open.
	var names []string
	err := filepath.WalkDir(filepath.Join(s.dir, trashDir), func(p string, e fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return ctx.Err()
		} else if err != nil || e.IsDir() {
			return errors.Join(err, ctx.Err())
		}
		rel, err := filepath.Rel(filepath.Join(s.dir, trashDir), p)
		names = append(names, rel)
		return err
	})
	if err == nil {
		err = s.db.read(nil, list)
	}
	if err != nil {
		return 0, err
	}
	names = slices.DeleteFunc(names, func(n string) bool {
		_, _, _, ok := parseTrashName(n)
		return known[n] || !ok
	})
	found := 0
	for c := range slices.Chunk(names, 256) {
		if err := ctx.Err(); err != nil {
			return found, err
		}
		n := 0
		// With the write lock no batch that moved one is open.
		if err := s.db.alone(func(on querier) error {
			aged, _, err := tick(on)
			if err != nil {
				return err
			}
			for _, name := range c {
				f, wall, why, _ := parseTrashName(name)
				var have int
				if err := on.QueryRowContext(ctx, `SELECT count(*) FROM trash WHERE object = ? AND file = ?`, f.h[:], name).Scan(&have); err != nil {
					return err
				}
				fi, err := os.Stat(s.trashPath(name))
				if errors.Is(err, fs.ErrNotExist) || have > 0 {
					continue
				} else if err != nil {
					return err
				}
				var size int64
				if b, err := openForm(s.trashPath(name), f.zstd); err == nil { // else damaged
					size = b.Size()
					b.Close()
				}
				if _, err := on.ExecContext(ctx, `INSERT INTO trash (kind, object, size, stored, zstd, why, wall, aged, file, moved) VALUES ('blob', ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
					f.h[:], size, fi.Size(), f.zstd, string(why), wall, aged, name); err != nil {
					return err
				}
				n++
			}
			return nil
		}); err != nil {
			return found, err
		}
		found += n
	}
	return found, nil
}
