package fsstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/purge"
)

// trashStore is a store and one blob's bytes, stored in either form.
type trashStore struct {
	*Store
	t    *testing.T
	data []byte
	d    reassemble.Digests
}

func (s *trashStore) check(err error) {
	s.t.Helper()
	if err != nil {
		s.t.Fatal(err)
	}
}

// put stores the blob as a store would choose to.
func (s *trashStore) put() {
	s.t.Helper()
	tf, err := s.CreateTemp()
	s.check(err)
	_, err = tf.Write(s.data)
	s.check(err)
	s.check(s.AdoptBlob(tf, s.d))
}

// putAs stores the blob as a file of the form given.
func (s *trashStore) putAs(zstd bool) {
	s.t.Helper()
	p := filepath.Join(s.TempDir(), "put")
	f, err := os.Create(p)
	s.check(err)
	if zstd {
		in, err := os.CreateTemp(s.t.TempDir(), "")
		s.check(err)
		defer in.Close()
		_, err = in.Write(s.data)
		s.check(err)
		_, err = compress(f, in, s.d.Size)
		s.check(err)
	} else {
		_, err = f.Write(s.data)
		s.check(err)
	}
	s.check(f.Close())
	defer os.Remove(p)
	s.check(s.place(p, zstd, s.d))
}

func (s *trashStore) del() { s.t.Helper(); s.check(s.TrashBlob(s.d.ID, "test")) }

func (s *trashStore) reopen() {
	s.t.Helper()
	dir := s.dir
	s.check(s.Close())
	st, err := Open(dir)
	s.check(err)
	s.Store = st
}

// undoMove is a crash between the deletion's commit and its file's move to trash.
func (s *trashStore) undoMove() {
	s.t.Helper()
	var file string
	s.check(s.db.row(`SELECT file FROM trash`, nil, &file))
	s.check(os.Rename(s.trashPath(file), s.filePath(s.d.ID, filepath.Ext(file) == zstSuffix)))
	s.check(s.exec(`UPDATE trash SET moved = 0`))
}

// back restores the latest deletion, wanting done or err.
func (s *trashStore) back(want bool, wantErr error) {
	s.t.Helper()
	var seq int64
	s.check(s.db.row(`SELECT max(seq) FROM trash`, nil, &seq))
	done, err := s.Restore(seq)
	if done != want || !errors.Is(err, wantErr) || wantErr == nil && err != nil {
		s.t.Fatalf("restored: %v, %v; want %v, %v", done, err, want, wantErr)
	}
}

// damage cuts short the file at p.
func (s *trashStore) damage(p string) {
	s.t.Helper()
	s.check(errors.Join(os.Chmod(p, 0o644), os.Truncate(p, 10)))
}

func (s *trashStore) onlyTrashed() string {
	s.t.Helper()
	fs := files(s.t, filepath.Join(s.dir, trashDir))
	if len(fs) != 1 {
		s.t.Fatalf("files in trash: %v", fs)
	}
	return fs[0]
}

func files(t *testing.T, dir string) (out []string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			out = append(out, p)
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTrashBlobs(t *testing.T) {
	failed := errors.New("failed")
	small, large, words := stream(1, 1000), stream(2, LargeBlob), bytes.Repeat([]byte("words, "), LargeBlob)
	tests := []struct {
		name  string
		data  []byte
		do    func(s *trashStore)
		live  bool
		trash []string // why, oldest first
		// files under blobs/ and trash/
		blobs, trashed int
	}{
		{"empty", nil, func(s *trashStore) { s.put(); s.del() }, false, []string{"test"}, 0, 0},
		{"small", small, func(s *trashStore) { s.put(); s.del() }, false, []string{"test"}, 0, 0},
		{"large", large, func(s *trashStore) { s.put(); s.del() }, false, []string{"test"}, 0, 1},
		{"large, compressed", words, func(s *trashStore) { s.put(); s.del() }, false, []string{"test"}, 0, 1},
		{"not there", large, func(s *trashStore) { s.del() }, false, nil, 0, 0},
		{"stored again", large, func(s *trashStore) { s.put(); s.del(); s.put() }, true, []string{"test"}, 1, 1},
		{"twice", large, func(s *trashStore) { s.put(); s.del(); s.put(); s.del() }, false, []string{"test", "test"}, 0, 2},
		{"small, twice", small, func(s *trashStore) { s.put(); s.del(); s.put(); s.del() }, false, []string{"test", "test"}, 0, 0},
		{"in both forms", words, func(s *trashStore) { s.putAs(true); s.del(); s.putAs(false); s.del() }, false, []string{"test", "test"}, 0, 2},
		{"stored again in a batch", large, func(s *trashStore) {
			s.put()
			s.check(s.Batch(func() error { s.del(); s.put(); return nil }))
		}, true, []string{"test"}, 1, 1},
		{"stored again and deleted in a batch", large, func(s *trashStore) {
			s.put()
			s.check(s.Batch(func() error { s.del(); s.put(); s.del(); return nil }))
		}, false, []string{"test", "test"}, 0, 2},
		{"a batch rolled back", large, func(s *trashStore) {
			s.put()
			if err := s.Batch(func() error { s.del(); return failed }); !errors.Is(err, failed) {
				s.t.Fatal(err)
			}
		}, true, nil, 1, 0},
		{"stored again, and rolled back", large, func(s *trashStore) {
			s.put()
			if err := s.Batch(func() error { s.del(); s.put(); return failed }); !errors.Is(err, failed) {
				s.t.Fatal(err)
			}
		}, true, nil, 1, 1},
		{"not yet moved", large, func(s *trashStore) { s.put(); s.del(); s.undoMove(); s.check(s.settleFiles()) }, false, []string{"test"}, 0, 1},
		{"not yet moved, reopened", large, func(s *trashStore) { s.put(); s.del(); s.undoMove(); s.reopen(); s.db.stopBackground() }, false, []string{"test"}, 0, 1},
		{"not yet moved, stored again", large, func(s *trashStore) { s.put(); s.del(); s.undoMove(); s.put() }, true, []string{"test"}, 1, 1},
		{"not yet moved, damaged, stored again", large, func(s *trashStore) {
			s.put()
			s.del()
			s.undoMove()
			p := s.filePath(s.d.ID, false)
			s.check(errors.Join(os.Chmod(p, 0o644), os.Truncate(p, 10)))
			s.put()
		}, true, []string{"test!"}, 1, 1},
		{"damaged, stored again", large, func(s *trashStore) {
			s.put()
			p := s.filePath(s.d.ID, false)
			s.check(errors.Join(os.Chmod(p, 0o644), os.Truncate(p, 10)))
			s.put()
		}, true, []string{"replaced!"}, 1, 1},
		{"lost, stored again", large, func(s *trashStore) {
			s.put()
			s.check(os.Remove(s.filePath(s.d.ID, false)))
			s.put()
		}, true, nil, 1, 0},
		{"lost, deleted", large, func(s *trashStore) {
			s.put()
			s.check(os.Remove(s.filePath(s.d.ID, false)))
			s.del()
		}, false, []string{"test!"}, 0, 0},
		{"kept for a proof", large, func(s *trashStore) { s.put(); s.check(s.DestroyProven(purge.Grant(), s.d.ID)) }, false, nil, 0, 0},
		{"deleted, then kept for a proof in a batch", large, func(s *trashStore) {
			s.put()
			s.check(s.Batch(func() error {
				s.del()
				s.put()
				return s.DestroyProven(purge.Grant(), s.d.ID)
			}))
		}, false, []string{"test"}, 0, 1},
		{"restored, empty", nil, func(s *trashStore) { s.put(); s.del(); s.back(true, nil) }, true, nil, 0, 0},
		{"restored, small", small, func(s *trashStore) { s.put(); s.del(); s.back(true, nil) }, true, nil, 0, 0},
		{"restored, large", large, func(s *trashStore) { s.put(); s.del(); s.back(true, nil) }, true, nil, 1, 0},
		{"restored, compressed", words, func(s *trashStore) { s.put(); s.del(); s.back(true, nil) }, true, nil, 1, 0},
		{"restored, and deleted", large, func(s *trashStore) { s.put(); s.del(); s.back(true, nil); s.del() }, false, []string{"test"}, 0, 1},
		{"restored in a batch", large, func(s *trashStore) {
			s.put()
			s.del()
			s.check(s.Batch(func() error { s.back(true, nil); return nil }))
		}, true, nil, 1, 0},
		{"restored in a batch rolled back, then again", large, func(s *trashStore) {
			s.put()
			s.del()
			if err := s.Batch(func() error { s.back(true, nil); return failed }); !errors.Is(err, failed) {
				s.t.Fatal(err)
			}
			s.back(true, nil)
		}, true, nil, 1, 0},
		{"restored, not yet moved", large, func(s *trashStore) { s.put(); s.del(); s.undoMove(); s.back(true, nil) }, true, nil, 1, 0},
		{"restored, stored already", large, func(s *trashStore) { s.put(); s.del(); s.put(); s.back(false, nil) }, true, []string{"test"}, 1, 1},
		{"restored, small, stored already", small, func(s *trashStore) { s.put(); s.del(); s.put(); s.back(false, nil) }, true, []string{"test"}, 0, 0},
		{"restored by a store that read it before it was damaged", words, func(s *trashStore) {
			s.put()
			s.del()
			p := s.onlyTrashed()
			if ok, err := s.fileIs(p, form{s.d.ID, true}); err != nil || !ok {
				s.t.Fatal(ok, err)
			}
			b, err := os.ReadFile(p)
			s.check(err)
			b[20] ^= 0xff
			s.check(errors.Join(os.Chmod(p, 0o644), os.WriteFile(p, b, 0o444)))
			s.back(false, reassemble.ErrDamaged)
		}, false, []string{"test!"}, 0, 1},
		{"restored, damaged", large, func(s *trashStore) {
			s.put()
			s.del()
			s.damage(s.onlyTrashed())
			s.back(false, reassemble.ErrDamaged)
		}, false, []string{"test!"}, 0, 1},
		{"restored, small, damaged", small, func(s *trashStore) {
			s.put()
			s.del()
			s.check(s.exec(`UPDATE trash SET data = x'00', zstd = 0`))
			s.back(false, reassemble.ErrDamaged)
		}, false, []string{"test!"}, 0, 0},
		{"restored, lost", large, func(s *trashStore) {
			s.put()
			s.del()
			s.check(os.Remove(s.onlyTrashed()))
			s.back(false, reassemble.ErrDamaged)
		}, false, []string{"test!"}, 0, 0},
		{"restored over a lost one", large, func(s *trashStore) {
			s.put()
			s.del()
			s.put()
			s.check(os.Remove(s.filePath(s.d.ID, false)))
			s.back(true, nil)
		}, true, nil, 1, 0},
		{"restored over a damaged one", large, func(s *trashStore) {
			s.put()
			s.del()
			s.put()
			s.damage(s.filePath(s.d.ID, false))
			s.back(true, nil)
		}, true, []string{"replaced!"}, 1, 1},
		{"restored over a damaged one of the other form", words, func(s *trashStore) {
			s.putAs(true)
			s.del()
			s.putAs(false)
			s.damage(s.filePath(s.d.ID, false))
			s.back(true, nil)
		}, true, []string{"replaced!"}, 1, 1},
		{"restored over a small damaged one", small, func(s *trashStore) {
			s.put()
			s.del()
			s.put()
			s.check(s.exec(`UPDATE blobs SET data = x'00', zstd = 0`))
			s.back(true, nil)
		}, true, []string{"replaced!"}, 0, 0},
		// As an older store.db put back has it.
		{"found", large, func(s *trashStore) {
			s.put()
			s.del()
			s.check(s.exec(`DELETE FROM trash`))
			for _, want := range []int{1, 0} {
				if n, err := s.FindTrash(context.Background()); err != nil || n != want {
					s.t.Errorf("found %d, %v; want %d", n, err, want)
				}
			}
		}, false, []string{"test"}, 0, 1},
		{"found, and restored", words, func(s *trashStore) {
			s.put()
			s.del()
			s.check(s.exec(`DELETE FROM trash`))
			_, err := s.FindTrash(context.Background())
			s.check(err)
			s.back(true, nil)
		}, true, nil, 1, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, err := Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			s := &trashStore{st, t, tt.data, reassemble.DefaultHash.Digests(tt.data)}
			defer func() { s.Close() }()
			st.db.stopBackground() // its reads can hold back a move
			tt.do(s)

			live, err := s.StoredBlob(s.d.ID)
			if err != nil || live != tt.live {
				t.Errorf("a blob: %v, %v; want %v", live, err, tt.live)
			}
			sizes := map[reassemble.Hash]int64{}
			if live {
				sizes[s.d.ID] = s.d.Size
				b, err := s.OpenBlob(s.d.ID)
				s.check(err)
				checkRead(t, b, tt.data)
				b.Close()
			} else if hs, err := s.Lookup(reassemble.Digest{Kind: reassemble.DigestKind(s.id), Hex: s.d.ID.String(), Size: reassemble.NoSize}); err != nil || len(hs) > 0 {
				t.Errorf("looked up: %v, %v", hs, err)
			}
			checkTotals(t, s.Store, sizes)
			var got []string
			s.check(s.Trash(context.Background(), func(x reassemble.Trashed) error {
				if x.Object != s.d.ID || x.Kind != reassemble.TrashedBlob || x.At.IsZero() || x.Expired || x.Size != s.d.Size {
					t.Errorf("trashed %+v", x)
				}
				var data []byte
				var z, inline, moved bool
				var file *string
				if err := s.db.row(`SELECT zstd, data IS NOT NULL, data, file, moved FROM trash WHERE seq = ?`, []any{x.Seq}, &z, &inline, &data, &file, &moved); err != nil {
					return err
				}
				if !moved {
					t.Error("not moved")
				}
				whole := false
				if inline {
					if z {
						data, _ = zdec.DecodeAll(data, nil)
					}
					whole = string(data) == string(tt.data)
				} else {
					whole, _ = s.fileIs(s.trashPath(*file), form{s.d.ID, z})
				}
				why := string(x.Why)
				if !whole {
					why += "!"
				}
				got = append(got, why)
				return nil
			}))
			if !slices.Equal(got, tt.trash) {
				t.Errorf("in trash: %q, want %q", got, tt.trash)
			}
			if b, x := files(t, filepath.Join(s.dir, "blobs")), files(t, filepath.Join(s.dir, trashDir)); len(b) != tt.blobs || len(x) != tt.trashed {
				t.Errorf("files %v and %v, want %d and %d", b, x, tt.blobs, tt.trashed)
			}
			whole, never := slices.Contains(tt.trash, "test"), !slices.ContainsFunc(tt.trash, func(w string) bool { return strings.HasPrefix(w, "test") })
			if in, err := s.InTrash(s.d.ID, s.d.Size); err != nil || whole && !in || never && in {
				t.Errorf("in trash to read: %v, %v; whole %v, never %v", in, err, whole, never)
			}
			if in, err := s.InTrash(s.d.ID, s.d.Size+1); err != nil || in {
				t.Errorf("in trash to read, of another size: %v, %v", in, err)
			}
			if b, err := s.OpenTrashed(s.d.ID); whole {
				s.check(err)
				checkRead(t, b, tt.data)
				b.Close()
			} else if never && !errors.Is(err, reassemble.ErrNotFound) {
				t.Errorf("read from trash: %v", err)
			} else if err == nil {
				b.Close()
			}
			tot, err := s.TrashTotals()
			if err != nil || tot.Blobs != int64(len(tt.trash)) || tot.Bytes != int64(len(tt.trash))*s.d.Size || tot.Oldest.IsZero() != (len(tt.trash) == 0) {
				t.Errorf("totals %+v, %v", tot, err)
			}
			if left := files(t, s.TempDir()); len(left) > 0 {
				t.Errorf("temporary files left: %v", left)
			}
		})
	}
}

// TestTrashDurable: files leave blobs/ only once a checkpoint has made the deletion of their
// rows durable, which another connection's reader holds back.
func TestTrashDurable(t *testing.T) {
	st, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data := stream(2, LargeBlob)
	s := &trashStore{st, t, data, reassemble.DefaultHash.Digests(data)}
	defer func() { s.Close() }()
	st.db.stopBackground() // its reads can hold back a move
	s.put()
	tx, err := s.db.rd.Begin()
	s.check(err)
	var n int
	s.check(tx.QueryRow(`SELECT count(*) FROM blobs`).Scan(&n))
	count := func() string {
		return fmt.Sprint(len(files(t, filepath.Join(s.dir, "blobs"))), len(files(t, filepath.Join(s.dir, trashDir))))
	}
	s.del()
	if got := count(); got != "1 0" {
		t.Errorf("beside a reader, files in blobs and trash: %s, want 1 0", got)
	}
	s.check(tx.Rollback())
	s.check(s.settleFiles())
	if got := count(); got != "0 1" {
		t.Errorf("after it: %s, want 0 1", got)
	}
}

// TestDestroyDurable: a file whose row DestroyProven deleted stays while a reader holds back the
// checkpoint, and goes after, whoever it is that settles files then; not one stored again.
func TestDestroyDurable(t *testing.T) {
	defer func(d time.Duration) { checkpointEvery = d }(checkpointEvery)
	for _, tt := range []struct {
		name  string
		every time.Duration
		batch bool
		then  func(s *trashStore)
		want  int // files left
	}{
		{"settled again", time.Hour, false, func(s *trashStore) { s.check(s.settleFiles()) }, 0},
		{"deleted in a batch", time.Hour, true, func(s *trashStore) { s.check(s.settleFiles()) }, 0},
		{"reopened", time.Hour, false, (*trashStore).reopen, 0},
		{"in the background", 20 * time.Millisecond, false, func(s *trashStore) {}, 0},
		{"stored again", time.Hour, false, func(s *trashStore) { s.put(); s.check(s.settleFiles()) }, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checkpointEvery = tt.every
			st, err := Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			data := stream(2, LargeBlob)
			s := &trashStore{st, t, data, reassemble.DefaultHash.Digests(data)}
			defer func() { s.Close() }()
			s.put()
			tx, err := s.db.rd.Begin()
			s.check(err)
			var n int
			s.check(tx.QueryRow(`SELECT count(*) FROM blobs`).Scan(&n))
			del := func() error { return s.DestroyProven(purge.Grant(), s.d.ID) }
			if tt.batch {
				s.check(s.Batch(del))
			} else {
				s.check(del())
			}
			left := func() int { return len(files(t, filepath.Join(s.dir, "blobs"))) }
			time.Sleep(3 * tt.every % time.Second)
			if left() != 1 {
				t.Error("destroyed before its deletion was durable")
			}
			s.check(tx.Rollback())
			tt.then(s)
			var waiting int
			for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				s.check(s.db.row(`SELECT count(*) FROM destroying`, nil, &waiting))
				if waiting == 0 || time.Now().After(end) {
					break
				}
			}
			if waiting != 0 || left() != tt.want {
				t.Errorf("%d waiting, %d files left; want 0, %d", waiting, left(), tt.want)
			}
		})
	}
}

// TestFlushTrash: files whose rows are destroyed go once a checkpoint has made that durable,
// and not in a batch rolled back.
func TestFlushTrash(t *testing.T) {
	defer func(d time.Duration) { flushWait = d }(flushWait)
	flushWait = 100 * time.Millisecond
	st, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data := stream(2, LargeBlob)
	s := &trashStore{st, t, data, reassemble.DefaultHash.Digests(data)}
	defer func() { s.Close() }()
	s.put()
	s.del()
	var seq int64
	s.check(s.db.row(`SELECT seq FROM trash`, nil, &seq))
	destroy := func(want int) {
		t.Helper()
		if gone, err := s.DestroyTrash(purge.Grant(), []int64{seq, 99}, nil); err != nil || len(gone) != want {
			t.Fatalf("destroyed %v, %v; want %d", gone, err, want)
		}
	}
	left := func(want int) {
		t.Helper()
		if fs := files(t, filepath.Join(s.dir, trashDir)); len(fs) != want {
			t.Fatalf("files left: %v, want %d", fs, want)
		}
	}
	destroy(0) // within the retention
	s.check(s.SetRetention(0))
	s.check(s.exec(`UPDATE trash SET moved = 0`))
	destroy(0)
	s.check(s.exec(`UPDATE trash SET moved = 1`))
	failed := errors.New("failed")
	if err := s.Batch(func() error { destroy(1); return failed }); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	s.check(s.FlushTrash(purge.Grant()))
	left(1)

	tx, err := s.db.rd.Begin()
	s.check(err)
	var n int
	s.check(tx.QueryRow(`SELECT count(*) FROM blobs`).Scan(&n))
	s.check(s.Batch(func() error { destroy(1); return nil }))
	left(1)
	if err := s.FlushTrash(purge.Grant()); err == nil {
		t.Error("flushed beside a reader of what was before")
	}
	left(1)
	s.check(tx.Rollback())
	// Found by another process before it went, it stays for that.
	if n, err := s.FindTrash(context.Background()); err != nil || n != 1 {
		t.Fatalf("found %d, %v", n, err)
	}
	s.check(s.FlushTrash(purge.Grant()))
	left(1)
	s.check(s.db.row(`SELECT seq FROM trash`, nil, &seq))
	destroy(1)
	s.check(s.FlushTrash(purge.Grant()))
	left(0)

	defer func() {
		if recover() == nil {
			t.Error("destroyed without a permit")
		}
	}()
	s.DestroyTrash(purge.Permit{}, nil, nil)
}

// TestStoredAtOnce stores each of many blobs from several goroutines in one batch, whose
// statements must not come between one another's: replacing a row takes two.
func TestStoredAtOnce(t *testing.T) {
	st, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const n = 200
	if err := st.Batch(func() error {
		var g errgroup.Group
		for i := range n {
			data := stream(byte(i), 100)
			d := reassemble.DefaultHash.Digests(data)
			start := make(chan struct{})
			for range 8 {
				g.Go(func() error { <-start; return st.adoptSmall(data, d) })
			}
			close(start)
		}
		return g.Wait()
	}); err != nil {
		t.Fatal(err)
	}
	if tot, err := st.Totals(); err != nil || tot.Blobs != n || tot.Bytes != n*100 {
		t.Errorf("totals %+v, %v", tot, err)
	}
}

// TestOwedToCommit: a commit, which holds up every other writer, has only the name of a file placed
// to sync, but all of one that was there already, by whom it is not known.
func TestOwedToCommit(t *testing.T) {
	for _, tt := range []struct {
		name  string
		there bool
	}{{"placed", false}, {"there already", true}} {
		t.Run(tt.name, func(t *testing.T) {
			st, err := Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			data := stream(2, LargeBlob)
			s := &trashStore{st, t, data, reassemble.DefaultHash.Digests(data)}
			defer func() { s.Close() }()
			dst := s.filePath(s.d.ID, false)
			if tt.there {
				s.check(os.MkdirAll(filepath.Dir(dst), 0o755))
				s.check(os.WriteFile(dst, s.data, 0o444))
			}
			want := unsynced{dirs: []string{filepath.Dir(dst)}}
			if tt.there {
				want = unsynced{files: []string{dst}}
			}
			src := filepath.Join(s.TempDir(), "put")
			s.check(os.WriteFile(src, s.data, 0o600))
			s.check(s.BatchScope(func(v reassemble.Store) error {
				b := v.(*Store).db.own
				if err := v.(*Store).place(src, false, s.d); err != nil {
					return err
				}
				if !reflect.DeepEqual(b.toSync, want) {
					t.Errorf("owed %+v, want %+v", b.toSync, want)
				}
				if err := v.(*Store).Checkpoint(); err != nil {
					return err
				}
				if !reflect.DeepEqual(b.toSync, unsynced{}) {
					t.Errorf("owed %+v once committed", b.toSync)
				}
				return nil
			}))
			if ok, err := s.StoredBlob(s.d.ID); err != nil || !ok {
				t.Errorf("stored: %v, %v", ok, err)
			}
		})
	}
}
