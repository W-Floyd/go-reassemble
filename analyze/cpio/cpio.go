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

var ID = reassemble.OpID{Name: "cpio", Version: 1}

const headerLen = 110

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "members analyzed at once (ChildAsync)" }

func isMagic(b []byte) bool {
	return bytes.HasPrefix(b, []byte("070701")) || bytes.HasPrefix(b, []byte("070702"))
}

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= headerLen && isMagic(head)
}

type header struct {
	mode, fileSize, nameSize int64
}

func parseHeader(h []byte) (header, error) {
	if !isMagic(h) {
		return header{}, errors.New("bad magic")
	}
	field := func(i int) (int64, error) {
		return strconv.ParseInt(string(h[6+8*i:14+8*i]), 16, 64)
	}
	var r header
	var err error
	if r.mode, err = field(1); err != nil {
		return r, err
	}
	if r.fileSize, err = field(6); err != nil {
		return r, err
	}
	if r.nameSize, err = field(11); err != nil {
		return r, err
	}
	return r, nil
}

func align4(n int64) int64 { return (n + 3) &^ 3 }

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	var b splice.Builder
	var done int64
	literal := func(end int64) error {
		p := make([]byte, end-done)
		if _, err := obj.ReadAt(p, done); err != nil && err != io.EOF {
			return err
		}
		b.Literal(p)
		done = end
		return nil
	}
	hdr := make([]byte, headerLen)
	members := 0
	for off := int64(0); off+headerLen <= size; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := obj.ReadAt(hdr, off); err != nil {
			return nil, err
		}
		if !isMagic(hdr) {
			if members == 0 {
				return nil, errors.New("bad magic")
			}
			// Between concatenated archives there may be zero padding.
			next, ok := skipZeros(obj, off, size)
			if !ok {
				break
			}
			off = next
			continue
		}
		h, err := parseHeader(hdr)
		if err != nil {
			return nil, fmt.Errorf("header at %d: %w", off, err)
		}
		if h.nameSize <= 0 || h.fileSize < 0 {
			return nil, fmt.Errorf("header at %d: bad sizes", off)
		}
		name := make([]byte, h.nameSize)
		if _, err := obj.ReadAt(name, off+headerLen); err != nil {
			return nil, err
		}
		path := string(bytes.TrimRight(name, "\x00"))
		data := off + align4(headerLen+h.nameSize)
		next := data + align4(h.fileSize)
		if data+h.fileSize > size {
			return nil, fmt.Errorf("%s runs past the end of the archive", path)
		}
		if h.mode&0o170000 == 0o100000 && h.fileSize > 0 {
			if err := literal(data); err != nil {
				return nil, err
			}
			in := emit.ChildAsync(io.NewSectionReader(obj, data, h.fileSize), reassemble.Hint{Path: path})
			b.Entry(b.Pending(in, h.fileSize), reassemble.Entry{Path: path, Mode: strconv.FormatInt(h.mode&0o7777, 8)})
			done = data + h.fileSize
			members++
		}
		off = min(next, size)
	}
	if members == 0 {
		return nil, errors.New("no regular files")
	}
	if err := literal(size); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}

// Stream reports the members Analyze would emit, reading the archive once.
func (Analyzer) Stream(ctx context.Context, r io.Reader, size int64, span func(reassemble.Span) error) error {
	sr := &forward{r: r}
	sized := size >= 0
	if !sized {
		// Read on until a header does not fit, as Analyze stops where one would not.
		size = math.MaxInt64
	}
	var done int64
	hdr := make([]byte, headerLen)
	members := 0
	for off := int64(0); off+headerLen <= size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := sr.readAt(hdr, off); err != nil {
			if !sized && sr.ended {
				break
			}
			return err
		}
		if !isMagic(hdr) {
			if members == 0 {
				return errors.New("bad magic")
			}
			next, ok := skipZeros(sr, off, size)
			if !ok {
				break
			}
			off = next
			continue
		}
		h, err := parseHeader(hdr)
		if err != nil {
			return fmt.Errorf("header at %d: %w", off, err)
		}
		if h.nameSize <= 0 || h.fileSize < 0 {
			return fmt.Errorf("header at %d: bad sizes", off)
		}
		name := make([]byte, h.nameSize)
		if err := sr.readAt(name, off+headerLen); err != nil {
			return err
		}
		path := string(bytes.TrimRight(name, "\x00"))
		data := off + align4(headerLen+h.nameSize)
		next := data + align4(h.fileSize)
		if data+h.fileSize > size {
			return fmt.Errorf("%s runs past the end of the archive", path)
		}
		if h.mode&0o170000 == 0o100000 && h.fileSize > 0 {
			if err := span(reassemble.Span{Off: done, Len: data - done}); err != nil {
				return err
			}
			if err := span(reassemble.Span{Off: data, Len: h.fileSize, Member: &reassemble.Entry{Path: path, Mode: strconv.FormatInt(h.mode&0o7777, 8)}, Final: true}); err != nil {
				return err
			}
			done = data + h.fileSize
			members++
		}
		off = min(next, size)
	}
	if members == 0 {
		return errors.New("no regular files")
	}
	if !sized {
		n, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, r, make([]byte, 64<<10))
		if err != nil {
			return err
		}
		size = sr.pos + n
	}
	if size > done {
		return span(reassemble.Span{Off: done, Len: size - done})
	}
	return nil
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
