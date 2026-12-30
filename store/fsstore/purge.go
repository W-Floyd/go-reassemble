package fsstore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/purge"
)

// DestroyTrash deletes those of seqs from trash that are past older, or if nil the retention, and whose files
// have moved there, and returns them. Their files go with the next FlushTrash.
func (s *Store) DestroyTrash(p purge.Permit, seqs []int64, older *time.Duration) (gone []int64, err error) {
	p.Check()
	var files []string
	alone := false
	err = s.db.writeAll(nil, func(on querier, b *batch) (int64, error) {
		now, keep, err := storeTime(on)
		if err != nil {
			return 0, err
		}
		if older != nil {
			keep = *older
		}
		for _, seq := range seqs {
			var file sql.NullString
			err := on.QueryRowContext(ctx, `DELETE FROM trash WHERE seq = ? AND moved = 1 AND ? - aged >= ? RETURNING file`, seq, now, int64(keep)).Scan(&file)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			} else if err != nil {
				return 0, err
			}
			gone = append(gone, seq)
			if file.Valid {
				files = append(files, file.String)
			}
		}
		if alone = b == nil; !alone {
			b.pendingMu.Lock()
			b.purged = append(b.purged, files...)
			b.pendingMu.Unlock()
		}
		return 0, nil
	})
	if err != nil {
		return nil, err
	}
	if alone {
		s.addPurged(files)
	}
	return gone, nil
}

func (s *Store) addPurged(files []string) {
	s.purgedMu.Lock()
	defer s.purgedMu.Unlock()
	s.purged = append(s.purged, files...)
}

// flushWait bounds how long FlushTrash waits for a reader to let a checkpoint by; tests set it.
var flushWait = 30 * time.Second

// FlushTrash unlinks the files of what DestroyTrash deleted and has committed, once that, and
// so all that proved it was not needed, is durable. A crash before leaves files no row
// names, which FindTrash gives rows again.
func (s *Store) FlushTrash(p purge.Permit) error {
	p.Check()
	s.purgedMu.Lock()
	files := s.purged
	s.purged = nil
	s.purgedMu.Unlock()
	if len(files) == 0 {
		return nil
	}
	if err := s.db.durable(flushWait); err != nil {
		s.addPurged(files)
		return err
	}
	for len(files) > 0 {
		c := files[:min(len(files), 256)]
		if err := s.db.alone(func(on querier) error {
			for _, f := range c {
				// Another process may have found it without a row, and given it one.
				var n int
				if t, _, _, ok := parseTrashName(f); !ok {
					return fmt.Errorf("fsstore: %q in trash", f)
				} else if err := on.QueryRowContext(ctx, `SELECT count(*) FROM trash WHERE object = ? AND file = ?`, t.h[:], f).Scan(&n); err != nil {
					return err
				}
				if n > 0 {
					continue
				}
				if err := destroyFile(s.trashPath(f)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			s.addPurged(files)
			return err
		}
		files = files[len(c):]
	}
	return nil
}

// durable returns once what is committed now survives a power loss: a checkpoint syncs the
// log before it copies it, and one that has copied all there was has synced it.
func (d *db) durable(wait time.Duration) error {
	need := -1
	for end := time.Now().Add(wait); ; time.Sleep(50 * time.Millisecond) {
		var busy, logged, done int
		d.ckMu.Lock()
		err := d.rowMain(`PRAGMA wal_checkpoint(PASSIVE)`, nil, &busy, &logged, &done)
		d.ckMu.Unlock()
		if err != nil {
			return err
		}
		if need < 0 {
			need = logged
		}
		// A log shorter than it was began again, which it does only when all is copied.
		if busy == 0 && (done >= need || logged < need) {
			return nil
		}
		if time.Now().After(end) {
			return errors.New("fsstore: a reader holds back the checkpoint")
		}
	}
}

// DestroyRefLog deletes what the ref log says of refs moved from olds, past older, or if nil the retention.
func (s *Store) DestroyRefLog(p purge.Permit, olds []reassemble.Hash, older *time.Duration) (int, error) {
	p.Check()
	n := 0
	err := s.db.writeAll(nil, func(on querier, _ *batch) (int64, error) {
		n = 0
		now, keep, err := storeTime(on)
		if err != nil {
			return 0, err
		}
		if older != nil {
			keep = *older
		}
		for _, h := range olds {
			res, err := on.ExecContext(ctx, `DELETE FROM ref_log WHERE old = ? AND ? - aged >= ?`, h[:], now, int64(keep))
			if err != nil {
				return 0, err
			}
			k, _ := res.RowsAffected()
			n += int(k)
		}
		return 0, nil
	})
	return n, err
}

// TrashedInputs calls fn with what each recipe in trash takes, and each object with views
// there has as one. A recipe that does not decode builds nothing, restored or not.
func (s *Store) TrashedInputs(ctx context.Context, fn func(seq int64, of reassemble.Hash, inputs []reassemble.Hash) error) error {
	return s.db.read(nil, func(on querier) error {
		return scanRowsCtx(ctx, on, `SELECT seq, kind, object, recipe, data FROM trash WHERE kind IN ('recipe', 'views')`, nil, func(rows *sql.Rows) error {
			var seq int64
			var kind string
			var object, recipe, data []byte
			if err := rows.Scan(&seq, &kind, &object, &recipe, &data); err != nil {
				return err
			}
			if kind == string(reassemble.TrashedRecipe) {
				r, err := decodeRecipe(object, recipe, data)
				if err != nil {
					return nil
				}
				var in []reassemble.Hash
				for _, i := range r.Inputs {
					if i.Ref != nil {
						in = append(in, i.Ref.ID)
					}
				}
				return fn(seq, r.Target.ID, in)
			}
			var vs [][4]string
			if json.Unmarshal(data, &vs) != nil {
				return nil
			}
			for _, v := range vs {
				of, err1 := reassemble.ParseHash(strings.ToLower(v[0]))
				id, err2 := reassemble.ParseHash(strings.ToLower(v[1]))
				if err1 != nil || err2 != nil {
					continue
				}
				if err := fn(seq, of, []reassemble.Hash{id}); err != nil {
					return err
				}
			}
			return nil
		})
	})
}

// openedAs is a blob as OpenForProof opened it.
type openedAs struct {
	blobRow
	fi os.FileInfo // its file's, if one
}

// OpenForProof is OpenBlob reading what is on disk, none of it from frames decoded before,
// and what Unchanged compares: given with ErrDamaged too, for a blob that does not decode.
func (s *Store) OpenForProof(h reassemble.Hash) (reassemble.Blob, any, error) {
	var r *blobRow
	if err := s.db.read([]reassemble.Hash{h}, func(on querier) (err error) {
		r, err = s.blobRow(on, h)
		return err
	}); err != nil {
		return nil, nil, err
	}
	if r == nil {
		return nil, nil, fmt.Errorf("%w: blob %s", reassemble.ErrNotFound, h)
	}
	if !r.file {
		data := r.data
		if r.zstd {
			var err error
			if data, err = zdec.DecodeAll(data, nil); err != nil {
				return nil, openedAs{blobRow: *r}, fmt.Errorf("%w: blob %s: %w", reassemble.ErrDamaged, h, err)
			}
		}
		return smallBlob{bytes.NewReader(data)}, openedAs{blobRow: *r}, nil
	}
	// Before it is opened: a file put in its place meanwhile is another than this.
	fi, err := os.Stat(s.filePath(h, r.zstd))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	b, err := s.openFile(h, r.zstd, r.stored)
	if pe := (*fs.PathError)(nil); err != nil && !errors.Is(err, reassemble.ErrNotFound) && !errors.As(err, &pe) {
		return nil, openedAs{*r, fi}, fmt.Errorf("%w: blob %s: %w", reassemble.ErrDamaged, h, err)
	}
	if err != nil {
		return nil, nil, err
	}
	return fresh(b), openedAs{*r, fi}, nil
}

// fresh has b read by no frames decoded before it was opened.
func fresh(b reassemble.Blob) reassemble.Blob {
	if z, ok := b.(*seekableBlob); ok {
		z.id, z.path = seekableIDs.Add(1), ""
	}
	return b
}

// Unchanged reports whether h is stored as it was when as was returned for it.
func (s *Store) Unchanged(h reassemble.Hash, as any) (bool, error) {
	was, ok := as.(openedAs)
	if !ok {
		return false, fmt.Errorf("fsstore: %T is not of OpenForProof", as)
	}
	var r *blobRow
	if err := s.db.read(nil, func(on querier) (err error) {
		r, err = s.blobRow(on, h)
		return err
	}); err != nil || r == nil {
		return false, err
	}
	if r.file != was.file || r.zstd != was.zstd || r.size != was.size || !bytes.Equal(r.data, was.data) {
		return false, nil
	}
	if !r.file {
		return true, nil
	}
	fi, err := os.Stat(s.filePath(h, r.zstd))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return was.fi != nil && os.SameFile(fi, was.fi) && fi.Size() == was.fi.Size() && fi.ModTime().Equal(was.fi.ModTime()), nil
}
