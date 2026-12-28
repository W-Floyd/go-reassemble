package zipvfs

import (
	"errors"
	"fmt"
	"io"
)

// In a file whose data area passes LockOff, the LockLen bytes there, where SQLite takes its
// locks, are never written, and ZIPVFS's offsets leave them out: what they put at LockOff follows
// the gap. LockOff is SQLite's PENDING_BYTE. LockLen is only observed, in files of 4 KiB and of
// 64 KiB pages: SQLite itself skips one page there, and ZIPVFS's source is not public.
const (
	LockOff = 1 << 30
	LockLen = 64 << 10
)

// Lock is a file's lock gap, zeros: all else of the file is laid out as if it were not there.
// A nil Lock is of a file that has none.
type Lock struct {
	Off int64 `json:"off"`
	Len int64 `json:"len"`
}

func (l *Lock) check() error {
	if l != nil && (l.Off < HeaderSize || l.Len < 1 || l.Len > 65536) {
		return fmt.Errorf("lock gap of %d bytes at %d", l.Len, l.Off)
	}
	return nil
}

// without is the size of a file of size less its lock gap.
func (l *Lock) without(size int64) (int64, error) {
	if l == nil {
		return size, nil
	}
	if l.Off > size-l.Len {
		return 0, fmt.Errorf("lock gap of %d bytes at %d of a %d-byte file", l.Len, l.Off, size)
	}
	return size - l.Len, nil
}

// Reader reads r, a file with the lock gap, without it.
func (l *Lock) Reader(r io.ReaderAt) io.ReaderAt {
	if l == nil {
		return r
	}
	return lockReader{r, *l}
}

type lockReader struct {
	r io.ReaderAt
	l Lock
}

func (r lockReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.l.Off {
		return r.r.ReadAt(p, off+r.l.Len)
	}
	if int64(len(p)) <= r.l.Off-off {
		return r.r.ReadAt(p, off)
	}
	k := r.l.Off - off
	if n, err := r.r.ReadAt(p[:k], off); int64(n) < k {
		return n, err
	}
	n, err := r.r.ReadAt(p[k:], r.l.Off+r.l.Len)
	return int(k) + n, err
}

// writer adds the lock gap to what is written, a whole file without it, to w.
func (l *Lock) writer(w io.Writer) io.Writer {
	if l == nil {
		return w
	}
	return &lockWriter{w, l.Off, l.Len}
}

type lockWriter struct {
	w      io.Writer
	before int64 // bytes yet to write before the gap
	len    int64 // 0 once written
}

func (w *lockWriter) Write(p []byte) (int, error) {
	k := 0
	if w.len > 0 {
		k = int(min(int64(len(p)), w.before))
		if n, err := w.w.Write(p[:k]); err != nil {
			return n, err
		}
		if w.before -= int64(k); w.before > 0 {
			return k, nil
		}
		if _, err := w.w.Write(make([]byte, w.len)); err != nil {
			return k, err
		}
		w.len = 0
	}
	n, err := w.w.Write(p[k:])
	return k + n, err
}

// ranges writes [off, off+n) of a file of size to w: the lock gap's part as zeros, and the
// rest by build, given size and offsets without the gap.
func (l *Lock) ranges(size, off, n int64, w io.Writer, build func(size, off, n int64) error) error {
	if l == nil {
		return build(size, off, n)
	}
	size, err := l.without(size)
	if err != nil {
		return err
	}
	if off < 0 || n < 0 || off+n > size+l.Len {
		return errors.New("range past the file")
	}
	end, after := off+n, l.Off+l.Len
	if off < l.Off {
		if err := build(size, off, min(end, l.Off)-off); err != nil {
			return err
		}
	}
	if z := min(end, after) - max(off, l.Off); z > 0 {
		if _, err := w.Write(make([]byte, z)); err != nil {
			return err
		}
	}
	if from := max(off, after); end > from {
		return build(size, from-l.Len, end-from)
	}
	return nil
}
