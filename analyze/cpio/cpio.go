// Package cpio decomposes cpio archives in the newc format ("070701", or "070702" with
// checksums), as Linux initramfs images use, into their regular files. Concatenated archives
// are followed to the end.
package cpio

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "cpio", Version: 2} // 2 lists empty files and hard links

const (
	headerLen = 110
	trailer   = "TRAILER!!!" // the name of an archive's last header
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "members analyzed at once (ChildAsync)" }

// Relists: version 1 left out empty files and hard links.
func (Analyzer) Relists() (from, to int) { return 1, 2 }

func (Analyzer) Structure(kind string) bool { return false }

func isMagic(b []byte) bool {
	return bytes.HasPrefix(b, []byte("070701")) || bytes.HasPrefix(b, []byte("070702"))
}

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= headerLen && isMagic(head)
}

type header struct {
	mode, fileSize, nameSize int64
	nlink                    int64
	inode                    inode
}

// inode is what a file's hard links share: its number and device.
type inode struct{ ino, major, minor int64 }

func parseHeader(h []byte) (header, error) {
	if !isMagic(h) {
		return header{}, errors.New("bad magic")
	}
	field := func(i int) (int64, error) {
		return strconv.ParseInt(string(h[6+8*i:14+8*i]), 16, 64)
	}
	var r header
	var err error
	for _, f := range []struct {
		i  int
		to *int64
	}{{0, &r.inode.ino}, {1, &r.mode}, {4, &r.nlink}, {6, &r.fileSize}, {7, &r.inode.major}, {8, &r.inode.minor}, {11, &r.nameSize}} {
		if *f.to, err = field(f.i); err != nil {
			return r, err
		}
	}
	return r, nil
}

func align4(n int64) int64 { return (n + 3) &^ 3 }

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	return splice.FromSpans(obj, emit, func(span func(reassemble.Span) error) error {
		_, err := walk(ctx, obj, obj.Size(), nil, span)
		return err
	})
}

// links resolves an archive's files without data: a hard link's data is with one of its
// names, usually the last, and the others have size 0 as an empty file does.
type links struct {
	span   func(reassemble.Span) error
	data   map[inode]*reassemble.Entry // the name each linked file's data came with
	waits  []waiting                   // names whose data has not come
	listed bool
}

type waiting struct {
	e  *reassemble.Entry
	of inode
}

func (l *links) add(h header, e *reassemble.Entry, off int64) error {
	l.listed = true
	if h.fileSize == 0 {
		if h.nlink > 1 {
			if of := l.data[h.inode]; of != nil {
				return l.span(reassemble.Span{Member: e, Link: of})
			}
			l.waits = append(l.waits, waiting{e, h.inode})
			return nil
		}
		return l.span(reassemble.Span{Member: e, Final: true})
	}
	if err := l.span(reassemble.Span{Off: off, Len: h.fileSize, Member: e, Final: true}); err != nil || h.nlink <= 1 {
		return err
	}
	if l.data == nil {
		l.data = map[inode]*reassemble.Entry{}
	}
	l.data[h.inode] = e
	left := l.waits[:0]
	for _, w := range l.waits {
		if w.of != h.inode {
			left = append(left, w)
		} else if err := l.span(reassemble.Span{Member: w.e, Link: e}); err != nil {
			return err
		}
	}
	l.waits = left
	return nil
}

// end lists the names whose data never came: at an archive's end, as inodes are its own.
func (l *links) end() error {
	for _, w := range l.waits {
		if err := l.span(reassemble.Span{Member: w.e, Final: true}); err != nil {
			return err
		}
	}
	l.waits, l.data = nil, nil
	return nil
}

// Stream reports the members Analyze would emit, reading the archive once.
func (Analyzer) Stream(ctx context.Context, r io.Reader, size int64, span func(reassemble.Span) error) error {
	sr := &forward{r: r}
	if size >= 0 {
		_, err := walk(ctx, sr, size, nil, span)
		return err
	}
	// Read on until a header does not fit, as Analyze stops where one would not.
	done, err := walk(ctx, sr, math.MaxInt64, func() bool { return sr.ended }, span)
	if err != nil {
		return err
	}
	n, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, r, make([]byte, 64<<10))
	if err != nil {
		return err
	}
	if size = sr.pos + n; size > done {
		return span(reassemble.Span{Off: done, Len: size - done})
	}
	return nil
}

// walk reports the spans of the archives in r, of size bytes. With ended, which says whether r
// has, size is only a bound: walk leaves the last span to its caller, and returns where it
// starts.
func walk(ctx context.Context, r io.ReaderAt, size int64, ended func() bool, span func(reassemble.Span) error) (int64, error) {
	var done int64
	hdr := make([]byte, headerLen)
	l := links{span: span}
	for off := int64(0); off+headerLen <= size; {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if _, err := r.ReadAt(hdr, off); err != nil {
			if ended != nil && ended() {
				break
			}
			return 0, err
		}
		if !isMagic(hdr) {
			if !l.listed {
				return 0, errors.New("bad magic")
			}
			// Between concatenated archives there may be zero padding.
			next, ok := skipZeros(r, off, size)
			if !ok {
				break
			}
			off = next
			continue
		}
		h, err := parseHeader(hdr)
		if err != nil {
			return 0, fmt.Errorf("header at %d: %w", off, err)
		}
		if h.nameSize <= 0 || h.fileSize < 0 {
			return 0, fmt.Errorf("header at %d: bad sizes", off)
		}
		name := make([]byte, h.nameSize)
		if _, err := r.ReadAt(name, off+headerLen); err != nil {
			return 0, err
		}
		path := string(bytes.TrimRight(name, "\x00"))
		data := off + align4(headerLen+h.nameSize)
		next := data + align4(h.fileSize)
		if data+h.fileSize > size {
			return 0, fmt.Errorf("%s runs past the end of the archive", path)
		}
		if h.mode&0o170000 == 0o100000 {
			if h.fileSize > 0 {
				if err := span(reassemble.Span{Off: done, Len: data - done}); err != nil {
					return 0, err
				}
				done = data + h.fileSize
			}
			if err := l.add(h, &reassemble.Entry{Path: path, Mode: strconv.FormatInt(h.mode&0o7777, 8)}, data); err != nil {
				return 0, err
			}
		} else if path == trailer {
			if err := l.end(); err != nil {
				return 0, err
			}
		}
		off = min(next, size)
	}
	if err := l.end(); err != nil {
		return 0, err
	}
	if !l.listed {
		return 0, errors.New("no regular files")
	}
	if ended == nil && size > done {
		return size, span(reassemble.Span{Off: done, Len: size - done})
	}
	return done, nil
}

// forward reads a stream at offsets that only go forwards, but for the bytes of the last
// read that reached past what was read before: skipZeros looks again at a header that was
// not one.
type forward struct {
	r     io.Reader
	pos   int64  // read from r
	last  []byte // the last bytes read, ending at pos
	buf   []byte
	ended bool // r has
}

func (f *forward) ReadAt(p []byte, off int64) (int, error) {
	if err := f.readAt(p, off); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (f *forward) readAt(p []byte, off int64) error {
	whole := p
	if start := f.pos - int64(len(f.last)); off < start {
		return fmt.Errorf("cpio: read at %d, before %d", off, start)
	} else if off < f.pos {
		k := copy(p, f.last[off-start:])
		p, off = p[k:], off+int64(k)
	}
	if len(p) == 0 {
		return nil
	}
	if f.buf == nil {
		f.buf = make([]byte, 256<<10)
	}
	for off > f.pos {
		k, err := f.r.Read(f.buf[:min(int64(len(f.buf)), off-f.pos)])
		f.pos += int64(k)
		if err != nil {
			return f.eof(err)
		}
	}
	k, err := io.ReadFull(f.r, p)
	f.pos += int64(k)
	if err != nil {
		return f.eof(err)
	}
	f.last = append(f.last[:0], whole...)
	return nil
}

func (f *forward) eof(err error) error {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		f.ended = true
		return io.ErrUnexpectedEOF
	}
	return err
}

// skipZeros finds the next 4-aligned header after zero padding at off.
func skipZeros(obj io.ReaderAt, off, size int64) (int64, bool) {
	buf := make([]byte, 4)
	for ; off+headerLen <= size; off += 4 {
		if _, err := obj.ReadAt(buf, off); err != nil {
			return 0, false
		}
		if string(buf) == "0707" {
			return off, true
		}
		if !bytes.Equal(buf, []byte{0, 0, 0, 0}) {
			return 0, false
		}
	}
	return 0, false
}
