package fsstore

import (
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"sync"
	"sync/atomic"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// windowFrames is how many frames a blobTemp compresses before it judges whether
// compression pays: the frames worthCompressing would compress whole, so a blob of up to
// that many is judged exactly as one adopted from a plain temp file is.
const windowFrames = 2 * sampleFrames

// blobTemp is scratch space for bytes that will probably become a blob, written in the
// form they are stored in as they arrive, so that adopting them is a rename: a plain temp
// file was written raw, read back and written again compressed. Frames are compressed off
// the writer's goroutine, batchFrames at a time, and written in order.
//
// The first windowFrames frames are held until compression is judged from them. If it
// pays, the rest are compressed too; if not, the rest are written raw and not compressed.
// Either guess can be wrong for the whole: AdoptBlob then does what the store does with a
// plain temp file (see adoptRaw, unpack), at the cost of the second pass this saves.
//
// Under LargeBlob bytes it stays in memory, as a tempFile does.
type blobTemp struct {
	s      *Store
	n      int64   // written to it
	fn     int64   // written to f
	cur    *[]byte // the frame being filled; the whole blob while under a frame
	f      *os.File
	mode   int
	jobs   []*frameJob // compressing, in order
	window []*frameJob // compressed, not yet judged
	// offsets and starts are those of the frames written compressed.
	offsets, starts []int64

	mu      sync.Mutex
	sealed  atomic.Bool
	err     error         // sealing's
	rd      *seekableBlob // once sealed, if compressed
	adopted bool
	done    bool
}

const (
	judging = iota
	packed
	unpacked
)

type frameJob struct {
	raw  *[]byte
	z    []byte
	done chan struct{}
}

var frameBufs = sync.Pool{New: func() any { b := make([]byte, 0, chunkSize); return &b }}

func (s *Store) CreateBlobTemp() (reassemble.TempFile, error) {
	if s.db.ro {
		return nil, ErrReadOnly
	}
	return &blobTemp{s: s}, nil
}

func (t *blobTemp) Write(p []byte) (int, error) {
	if t.sealed.Load() || t.done {
		return 0, os.ErrClosed
	}
	n := len(p)
	for len(p) > 0 {
		if t.cur == nil {
			t.cur = frameBufs.Get().(*[]byte)
		}
		b := *t.cur
		k := copy(b[len(b):cap(b)], p)
		*t.cur, p = b[:len(b)+k], p[k:]
		if len(*t.cur) == chunkSize {
			if err := t.submit(); err != nil {
				return 0, err
			}
		}
	}
	t.n += int64(n)
	return n, nil
}

func (t *blobTemp) write(p []byte) error {
	k, err := countWriter{t.f, &t.s.written}.Write(p)
	t.fn += int64(k)
	return err
}

// submit hands the current frame on: written raw once compression has been judged not to
// pay, and otherwise compressed.
func (t *blobTemp) submit() error {
	buf := t.cur
	t.cur = nil
	if t.f == nil {
		f, err := createTemp(t.s.TempDir(), "blob-*")
		if err != nil {
			return err
		}
		t.f = f
	}
	if t.mode == unpacked {
		for len(t.jobs) > 0 { // compressed before the window was judged
			if err := t.retire(); err != nil {
				return err
			}
		}
		err := t.write(*buf)
		putFrame(buf)
		return err
	}
	j := &frameJob{raw: buf, done: make(chan struct{})}
	go func() {
		j.z = blobEnc.EncodeAll(*j.raw, nil)
		close(j.done)
	}()
	t.jobs = append(t.jobs, j)
	for len(t.jobs)+len(t.window) > max(batchFrames, windowFrames) {
		if err := t.retire(); err != nil {
			return err
		}
	}
	return nil
}

func putFrame(b *[]byte) {
	*b = (*b)[:0]
	frameBufs.Put(b)
}

// retire takes the oldest frame being compressed once it is done.
func (t *blobTemp) retire() error {
	j := t.jobs[0]
	t.jobs = t.jobs[1:]
	<-j.done
	switch t.mode {
	case judging:
		t.window = append(t.window, j)
		if len(t.window) == windowFrames {
			return t.judge()
		}
		return nil
	case packed:
		return t.writeFrame(j)
	default:
		err := t.write(*j.raw)
		putFrame(j.raw)
		return err
	}
}

// judge decides from the window whether the blob is to be compressed, and writes it.
func (t *blobTemp) judge() error {
	var raw, z int
	for _, j := range t.window {
		raw += len(*j.raw)
		z += len(j.z)
	}
	t.mode = unpacked
	if float64(z) <= (1-minSaving)*float64(raw) {
		t.mode = packed
		t.offsets, t.starts = []int64{0}, []int64{0}
	}
	w := t.window
	t.window = nil
	for _, j := range w {
		if t.mode == packed {
			if err := t.writeFrame(j); err != nil {
				return err
			}
			continue
		}
		err := t.write(*j.raw)
		putFrame(j.raw)
		if err != nil {
			return err
		}
	}
	return nil
}

func (t *blobTemp) writeFrame(j *frameJob) error {
	err := t.write(j.z)
	k := len(t.offsets) - 1
	t.offsets = append(t.offsets, t.offsets[k]+int64(len(j.z)))
	t.starts = append(t.starts, t.starts[k]+int64(len(*j.raw)))
	putFrame(j.raw)
	return err
}

// seal finishes writing: after it, the temp is read, or adopted.
func (t *blobTemp) seal() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sealed.Load() {
		return t.err
	}
	t.err = t.finish()
	t.sealed.Store(true)
	return t.err
}

func (t *blobTemp) finish() error {
	if t.done {
		return os.ErrClosed
	}
	if t.f == nil && t.n < LargeBlob {
		return nil // small: t.cur holds it all
	}
	if t.cur != nil {
		if err := t.submit(); err != nil {
			return err
		}
	}
	for len(t.jobs) > 0 {
		if err := t.retire(); err != nil {
			return err
		}
	}
	if t.mode == judging {
		if err := t.judge(); err != nil {
			return err
		}
	}
	if t.mode != packed {
		return nil
	}
	var table []byte
	for i := 1; i < len(t.offsets); i++ {
		table = binary.LittleEndian.AppendUint32(table, uint32(t.offsets[i]-t.offsets[i-1]))
		table = binary.LittleEndian.AppendUint32(table, uint32(t.starts[i]-t.starts[i-1]))
	}
	if err := t.write(seekTable(table, uint32(len(t.offsets)-1))); err != nil {
		return err
	}
	t.rd = newSeekable(t.f, t.offsets, t.starts)
	return nil
}

func (t *blobTemp) small() []byte {
	if t.cur == nil {
		return nil
	}
	return *t.cur
}

func (t *blobTemp) ReadAt(p []byte, off int64) (int, error) {
	if err := t.seal(); err != nil {
		return 0, err
	}
	switch {
	case t.rd != nil:
		return t.rd.ReadAt(p, off)
	case t.f != nil:
		return t.f.ReadAt(p, off)
	}
	return (&tempFile{buf: t.small()}).ReadAt(p, off)
}

func (t *blobTemp) Discard() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return nil
	}
	t.done = true
	t.sealed.Store(true)
	if !t.adopted {
		t.s.dropped.Add(t.fn)
	}
	if t.rd != nil {
		frames.drop(t.rd.id)
	}
	if t.f == nil {
		return nil
	}
	t.f.Close()
	err := os.Remove(t.f.Name())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// adoptBlobTemp makes t the blob d; AdoptBlob has checked d is not stored.
func (s *Store) adoptBlobTemp(t *blobTemp, d reassemble.Digests) error {
	if t.f == nil {
		return s.adoptSmall(t.small(), d)
	}
	path := t.f.Name()
	if t.rd != nil {
		frames.drop(t.rd.id)
	}
	if err := t.f.Close(); err != nil {
		return err
	}
	switch {
	case t.mode == unpacked && (d.Size+chunkSize-1)/chunkSize <= windowFrames:
		return s.place(path, false, d) // judged on all of it
	case t.mode == unpacked:
		return s.adoptRaw(path, d)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if float64(fi.Size()) <= (1-minSaving)*float64(d.Size) {
		return s.place(path, true, d)
	}
	// The window compressed, the whole does not save enough.
	raw, err := s.unpack(path)
	if err != nil {
		return err
	}
	defer os.Remove(raw)
	return s.place(raw, false, d)
}

// unpack decompresses the seekable file at path to a new temporary file.
func (s *Store) unpack(path string) (string, error) {
	b, err := openSeekable(path)
	if err != nil {
		return "", err
	}
	defer b.Close()
	out, err := createTemp(s.TempDir(), "raw-*")
	if err != nil {
		return "", err
	}
	_, err = io.CopyBuffer(countWriter{out, &s.written}, io.NewSectionReader(b, 0, b.Size()), make([]byte, chunkSize))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(out.Name())
		return "", err
	}
	return out.Name(), nil
}
