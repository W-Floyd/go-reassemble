package fsstore

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// Copies (reassemble.CopyStore) are raw files under cache/, sharded as blobs are. store.db
// knows nothing of them, so that nothing counting blobs can take one for a blob: the files
// are the index, and a file's time is when it was last read.
const copiesDir = "cache"

func (s *Store) copyPath(h reassemble.Hash) string {
	return shard(filepath.Join(s.dir, copiesDir), h.String())
}

func (s *Store) PutCopy(tf reassemble.TempFile, d reassemble.Digests) error {
	defer tf.Discard()
	if s.db.ro {
		return ErrReadOnly
	}
	t, ok := tf.(*tempFile)
	if !ok {
		return fmt.Errorf("fsstore: %T is not this store's CreateTemp's", tf)
	}
	if t.f == nil {
		f, err := createTemp(s.TempDir(), "copy-*")
		if err != nil {
			return err
		}
		t.f = f
		k, err := f.Write(t.buf)
		t.wrote(k)
		if err != nil {
			return err
		}
	}
	if t.n != d.Size {
		return fmt.Errorf("fsstore: copy of %s: %d bytes, want %d", d.ID, t.n, d.Size)
	}
	// Durable before it is in place: a range read of it may be all that is checked for long.
	if err := t.f.Sync(); err != nil {
		return err
	}
	dst := s.copyPath(d.ID)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.Chmod(t.f.Name(), 0o444); err != nil {
		return err
	}
	if err := os.Rename(t.f.Name(), dst); err != nil {
		return err
	}
	t.adopted = true
	return syncPath(filepath.Dir(dst))
}

func (s *Store) OpenCopy(h reassemble.Hash) (reassemble.Blob, error) {
	b, err := openForm(s.copyPath(h), false)
	if errors.Is(err, fs.ErrNotExist) {
		err = fmt.Errorf("%w: copy of %s", reassemble.ErrNotFound, h)
	}
	return b, err
}

func (s *Store) DropCopy(h reassemble.Hash) error {
	if s.db.ro {
		return ErrReadOnly
	}
	if err := os.Remove(s.copyPath(h)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Store) TouchCopy(h reassemble.Hash, at time.Time) error {
	if s.db.ro {
		return nil
	}
	return os.Chtimes(s.copyPath(h), at, at)
}

func (s *Store) Copies(fn func(c reassemble.StoredCopy) error) error {
	err := filepath.WalkDir(filepath.Join(s.dir, copiesDir), func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		h, err := reassemble.ParseHash(e.Name())
		if err != nil {
			return nil // not ours
		}
		fi, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) { // dropped by another process
			return nil
		} else if err != nil {
			return err
		}
		return fn(reassemble.StoredCopy{ID: h, Size: fi.Size(), Read: fi.ModTime()})
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Store) DiskSpace() (free, total int64, err error) { return diskSpace(s.dir) }

func (s *Store) CopyState() *reassemble.CopyState { return &s.copies }
