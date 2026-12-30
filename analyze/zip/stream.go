package zip

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"

	reassemble "github.com/W-Floyd/go-reassemble"
)

const (
	sigLocal      = "PK\x03\x04"
	sigDescriptor = "PK\x07\x08"
	flagDescribed = 1 << 3 // sizes and CRC follow the data, in a descriptor

	// maxDescribed bounds a described member's bytes read before its end is found. Ingest
	// holds them too, up to its own 64 MiB.
	maxDescribed = 64 << 20
	// maxTail bounds what follows the last member: the central directory, mostly.
	maxTail = 256 << 20
	// dirEndWindow is how far from the end archive/zip searches for the directory's end.
	dirEndWindow = 65 * 1024
)

// Stream reports the members Analyze would emit, reading the archive once. Members are found
// by their local headers; one whose sizes follow it ends where a descriptor recording its
// length begins. What follows the last local header is read whole, and archive/zip reads the
// central directory from the bytes kept, as Analyze does, failing where it would look at
// member data: the members it lists must be the ones streamed, and give their entries.
func (Analyzer) Stream(ctx context.Context, r io.Reader, size int64, span func(reassemble.Span) error) error {
	c := &cursor{r: r}
	var kept []run
	var locals []*local
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.fill(4); err != nil {
			return err
		}
		if c.off == 0 && string(c.buf[:4]) == sigSplit {
			return errPart
		}
		if string(c.buf[:4]) != sigLocal {
			break
		}
		l, hdr, err := c.header()
		if err != nil {
			return err
		}
		kept = append(kept, run{l.off, hdr})
		if err := span(reassemble.Span{Off: l.off, Len: int64(len(hdr))}); err != nil {
			return err
		}
		c.consume(len(hdr))
		l.data = c.off
		if l.flags&flagDescribed == 0 {
			if size >= 0 && l.csize > uint64(size-l.data) {
				return fmt.Errorf("%s runs past the end of the archive", l.name)
			}
			if err := l.report(span); err != nil {
				return err
			}
			if l.csize <= reassemble.RelistReads { // members may look at it
				if err := c.fill(int(l.csize)); err != nil {
					return err
				}
				kept = append(kept, run{c.off, bytes.Clone(c.buf[:l.csize])})
			}
			if err := c.skip(int64(l.csize)); err != nil {
				return err
			}
		} else {
			n, err := c.described(l.wide)
			if err != nil {
				return fmt.Errorf("%s: %w", l.name, err)
			}
			l.csize = uint64(n)
			if err := l.report(span); err != nil {
				return err
			}
			if n <= reassemble.RelistReads {
				kept = append(kept, run{c.off, bytes.Clone(c.buf[:n])})
			}
			c.consume(n)
			d := c.descriptor(l)
			kept = append(kept, run{c.off, d})
			if err := span(reassemble.Span{Off: c.off, Len: int64(len(d))}); err != nil {
				return err
			}
			c.consume(len(d))
		}
		locals = append(locals, l)
	}

	start := c.off
	if size < 0 {
		if err := c.rest(maxTail); err != nil {
			return err
		}
		size = c.off + int64(len(c.buf))
	}
	if size-start > maxTail {
		return fmt.Errorf("%d bytes after the last member", size-start)
	}
	if err := span(reassemble.Span{Off: start, Len: size - start}); err != nil {
		return err
	}
	if err := c.fill(int(size - start)); err != nil {
		return err
	}
	if c.off+int64(len(c.buf)) != size {
		return errors.New("longer than its size")
	}
	if last := size - int64(len(c.last)); last < start {
		kept = clip(kept, last)
		kept = append(kept, run{last, c.last})
	} else {
		kept = append(kept, run{start, c.buf})
	}
	empty, err := check(&keptView{size, kept}, size, locals)
	if err != nil {
		return err
	}
	for i := range empty {
		if err := span(reassemble.Span{Member: &empty[i]}); err != nil {
			return err
		}
	}
	return nil
}

// Foretell is by the central directory: a local header's length is not in it, nor whether a
// descriptor has a signature, but each member's length is, and where the next starts.
func (Analyzer) Foretell(r io.ReaderAt, size int64) ([]int64, error) {
	d, err := openSplit(r, []int64{size})
	if err != nil {
		return nil, err
	}
	es := slices.SortedFunc(slices.Values(d.entries), func(a, b central) int { return cmp.Compare(a.at, b.at) })
	var ends []int64
	for i, e := range es {
		next := d.dir
		if i+1 < len(es) {
			next = es[i+1].at
		}
		end := next
		if e.flags()&flagDescribed != 0 {
			end -= 16
			if e.csize > max32 || e.usize > max32 {
				end -= 8
			}
		}
		if data := end - int64(e.csize); e.csize > 0 && data > e.at {
			ends = append(ends, data)
		}
		if ends = append(ends, end); end < next {
			ends = append(ends, next)
		}
	}
	return append(ends, size), nil
}

// check matches the central directory, read from the bytes kept, against the local headers
// streamed, and fills in the members' entries from it. It returns the empty files.
func check(view io.ReaderAt, size int64, locals []*local) ([]reassemble.Entry, error) {
	z, err := zip.NewReader(view, size)
	if err != nil {
		return nil, fmt.Errorf("central directory: %w", err)
	}
	ms, empty, err := members(z, view, size)
	if err != nil {
		return nil, err
	}
	byData := make(map[int64]*local, len(locals))
	for _, l := range locals {
		byData[l.data] = l
	}
	for _, f := range z.File {
		off, err := f.DataOffset()
		if err != nil {
			return nil, err
		}
		l := byData[off]
		switch {
		case l == nil:
			return nil, fmt.Errorf("%s: no local header streamed at %d", f.Name, off)
		case l.name != f.Name:
			return nil, fmt.Errorf("local header %q is %q in the central directory", l.name, f.Name)
		case l.csize != f.CompressedSize64 || l.usize != f.UncompressedSize64 || l.crc != f.CRC32:
			return nil, fmt.Errorf("%s: sizes or CRC differ from the central directory", f.Name)
		}
	}
	var streamed []*local
	for _, l := range locals {
		if l.entry != nil {
			streamed = append(streamed, l)
		}
	}
	if len(streamed) != len(ms) {
		return nil, fmt.Errorf("streamed %d members, the central directory has %d", len(streamed), len(ms))
	}
	for i, m := range ms {
		if l := streamed[i]; l.data != m.off || int64(l.csize) != m.len {
			return nil, fmt.Errorf("%s: streamed at [%d, +%d), the central directory has [%d, +%d)", m.f.Name, l.data, l.csize, m.off, m.len)
		}
		*streamed[i].entry = m.entry
	}
	return empty, nil
}

// local is a local header as streamed, its sizes and CRC from its descriptor if it has one.
type local struct {
	off, data    int64
	name         string
	flags        uint16
	crc          uint32
	csize, usize uint64
	wide         bool              // zip64: a descriptor's sizes are 8 bytes
	entry        *reassemble.Entry // reported as a member's, to be filled in from the directory
}

// report reports l's data as a member, if it has any.
func (l *local) report(span func(reassemble.Span) error) error {
	if l.csize == 0 {
		return nil
	}
	l.entry = &reassemble.Entry{Path: l.name}
	return span(reassemble.Span{Off: l.data, Len: int64(l.csize), Member: l.entry})
}

// cursor reads a stream ahead as far as parsing needs.
type cursor struct {
	r     io.Reader
	off   int64  // of buf[0]
	buf   []byte // read, not consumed
	back  []byte // buf's array, reused once buf is consumed
	last  []byte // the last bytes read, at most dirEndWindow
	chunk []byte
}

// read reads into the cursor's chunk, at most n bytes.
func (c *cursor) read(n int64) ([]byte, error) {
	if c.chunk == nil {
		c.chunk = make([]byte, 256<<10)
	}
	for {
		k, err := c.r.Read(c.chunk[:min(int64(len(c.chunk)), n)])
		if k > 0 {
			c.keep(c.chunk[:k])
			return c.chunk[:k], nil
		}
		if err == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		if err != nil {
			return nil, err
		}
	}
}

func (c *cursor) more() error {
	b, err := c.read(1 << 62)
	if err != nil {
		return err
	}
	if len(c.buf) == 0 {
		if cap(c.back) > 4<<20 {
			c.back = nil // after a large described member
		}
		c.buf = c.back[:0]
	}
	if c.buf = append(c.buf, b...); cap(c.buf) > cap(c.back) {
		c.back = c.buf
	}
	return nil
}

// keep records b as the last bytes read.
func (c *cursor) keep(b []byte) {
	if len(b) >= dirEndWindow {
		c.last = append(c.last[:0], b[len(b)-dirEndWindow:]...)
		return
	}
	c.last = append(c.last, b...)
	if len(c.last) > 2*dirEndWindow {
		c.last = c.last[:copy(c.last, c.last[len(c.last)-dirEndWindow:])]
	}
}

func (c *cursor) fill(n int) error {
	for len(c.buf) < n {
		if err := c.more(); err != nil {
			return err
		}
	}
	return nil
}

// rest reads to the end, failing past max bytes not consumed.
func (c *cursor) rest(max int) error {
	for len(c.buf) <= max {
		if err := c.more(); err == io.ErrUnexpectedEOF {
			return nil
		} else if err != nil {
			return err
		}
	}
	return fmt.Errorf("over %d bytes after the last member", max)
}

func (c *cursor) consume(n int) {
	c.buf = c.buf[n:]
	c.off += int64(n)
}

// skip consumes n bytes, reading through those not yet read.
func (c *cursor) skip(n int64) error {
	k := int(min(n, int64(len(c.buf))))
	c.consume(k)
	for n -= int64(k); n > 0; {
		b, err := c.read(n)
		if err != nil {
			return err
		}
		c.off += int64(len(b))
		n -= int64(len(b))
	}
	return nil
}

// header parses the local header at the cursor, returning it and its bytes.
func (c *cursor) header() (*local, []byte, error) {
	if err := c.fill(30); err != nil {
		return nil, nil, err
	}
	h := c.buf
	nameLen, extraLen := int(le16(h[26:])), int(le16(h[28:]))
	if err := c.fill(30 + nameLen + extraLen); err != nil {
		return nil, nil, err
	}
	hdr := bytes.Clone(c.buf[:30+nameLen+extraLen])
	l := &local{
		off:   c.off,
		name:  string(hdr[30 : 30+nameLen]),
		flags: le16(hdr[6:]),
		crc:   le32(hdr[14:]),
		csize: uint64(le32(hdr[18:])),
		usize: uint64(le32(hdr[22:])),
	}
	for extra := hdr[30+nameLen:]; len(extra) >= 4; {
		id, n := le16(extra), int(le16(extra[2:]))
		if n > len(extra)-4 {
			break
		}
		if b := extra[4 : 4+n]; id == 1 {
			l.wide = true
			for _, v := range []*uint64{&l.usize, &l.csize} {
				if *v == 0xffffffff {
					if len(b) < 8 {
						return nil, nil, fmt.Errorf("%s: short zip64 field", l.name)
					}
					*v, b = binary.LittleEndian.Uint64(b), b[8:]
				}
			}
		}
		extra = extra[4+n:]
	}
	if l.flags&flagDescribed == 0 && l.csize == 0xffffffff {
		return nil, nil, fmt.Errorf("%s: zip64 size without its field", l.name)
	}
	return l, hdr, nil
}

// described reads ahead to the end of a described member's data, which starts at the cursor,
// and returns its length: where a descriptor with its signature and that length begins.
// Descriptors without a signature are not found, and fail.
func (c *cursor) described(wide bool) (int, error) {
	dlen := 16
	if wide {
		dlen = 24
	}
	from := 0
	for {
		i := bytes.Index(c.buf[from:], []byte(sigDescriptor))
		for i >= 0 && from+i+dlen <= len(c.buf) {
			q := from + i
			n := uint64(le32(c.buf[q+8:]))
			if wide {
				n = binary.LittleEndian.Uint64(c.buf[q+8:])
			}
			if n == uint64(q) {
				return q, nil
			}
			from = q + 1
			i = bytes.Index(c.buf[from:], []byte(sigDescriptor))
		}
		if i < 0 {
			from = max(from, len(c.buf)-3)
		}
		if len(c.buf) > maxDescribed {
			return 0, fmt.Errorf("no descriptor in %d bytes", len(c.buf))
		}
		if err := c.more(); err != nil {
			return 0, err
		}
	}
}

// descriptor returns the descriptor at the cursor, found by described, recording its CRC and
// uncompressed size in l.
func (c *cursor) descriptor(l *local) []byte {
	d := c.buf[:16]
	l.crc, l.usize = le32(d[4:]), uint64(le32(d[12:]))
	if l.wide {
		d = c.buf[:24]
		l.usize = binary.LittleEndian.Uint64(d[16:])
	}
	return bytes.Clone(d)
}

// run is bytes of the archive at off.
type run struct {
	off int64
	b   []byte
}

// clip cuts runs, in order, off at end.
func clip(runs []run, end int64) []run {
	for i, r := range runs {
		if r.off+int64(len(r.b)) > end {
			if r.off >= end {
				return runs[:i]
			}
			runs[i].b = r.b[:end-r.off]
			return runs[:i+1]
		}
	}
	return runs
}

var errNotKept = errors.New("zip: member data was not kept while streaming")

// keptView reads the bytes a stream kept: runs, in order, not overlapping.
type keptView struct {
	size int64
	runs []run
}

func (v *keptView) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("zip: negative offset")
	}
	if off >= v.size {
		return 0, io.EOF
	}
	var eof error
	if int64(len(p)) > v.size-off {
		p, eof = p[:v.size-off], io.EOF
	}
	n := 0
	for n < len(p) {
		o := off + int64(n)
		i := sort.Search(len(v.runs), func(i int) bool { return v.runs[i].off+int64(len(v.runs[i].b)) > o })
		if i == len(v.runs) || v.runs[i].off > o {
			return n, errNotKept
		}
		n += copy(p[n:], v.runs[i].b[o-v.runs[i].off:])
	}
	return n, eof
}

func le16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
