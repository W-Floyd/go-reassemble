package zip

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
	"sort"

	"github.com/klauspost/compress/flate"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// A zip may be split into parts, "disks" (APPNOTE 4.4.19 to 4.4.24, 8.5). End to end they are
// the split marker and then what a zip is, but that each offset counts from the start of the
// part it names: read only with the parts' sizes, which nothing in the file says.

const (
	sigSplit     = sigDescriptor // starts the first part
	sigCentral   = "PK\x01\x02"
	sigEnd64     = "PK\x06\x06"
	sigLocator64 = "PK\x06\x07"
	sigEnd       = "PK\x05\x06"

	localLen   = 30
	centralLen = 46

	max16 = 1<<16 - 1
	max32 = 1<<32 - 1
)

var errPart = errors.New("a part of a split zip, or its parts' sizes are not known")

// split is the central directory of a split zip, its offsets counted from the first byte.
type split struct {
	dir     int64 // where it starts
	size    int64 // the file's
	entries []central
}

type central struct {
	header []byte // the directory's, whole
	name   string
	extra  []byte // its extra fields but zip64
	at     int64  // its local header
	csize  uint64
	usize  uint64
}

func (c *central) flags() uint16  { return le16(c.header[8:]) }
func (c *central) method() uint16 { return le16(c.header[10:]) }
func (c *central) crc() uint32    { return le32(c.header[16:]) }

// findEnd finds the end record in tail, a file's last bytes: only its comment follows it.
func findEnd(tail []byte) int {
	for at := len(tail) - endLen; at >= 0; at-- {
		if bytes.HasPrefix(tail[at:], []byte(sigEnd)) && at+endLen+int(le16(tail[at+20:])) == len(tail) {
			return at
		}
	}
	return -1
}

// LastOf is by the end record, or zip64's locator before it.
func (Analyzer) LastOf(r io.ReaderAt, size int64) int {
	tail, err := readAt(r, max(0, size-endLen-maxComment-locator64Len), min(size, endLen+maxComment+locator64Len))
	if err != nil {
		return 0
	}
	at := findEnd(tail)
	if at < 0 {
		return 0
	}
	n := int64(le16(tail[at+4:])) + 1
	if l := at - locator64Len; l >= 0 && bytes.HasPrefix(tail[l:], []byte(sigLocator64)) {
		n = int64(le32(tail[l+16:]))
	}
	if n < 2 || n > 1<<30 {
		return 0
	}
	return int(n)
}

func readAt(r io.ReaderAt, off, n int64) ([]byte, error) {
	b := make([]byte, n)
	if k, err := r.ReadAt(b, off); k < len(b) {
		return nil, cmp.Or(err, io.ErrUnexpectedEOF)
	}
	return b, nil
}

// openSplit reads the directory of r, parts of sizes end to end. It fails unless what the
// records say of the parts is so of these.
func openSplit(r io.ReaderAt, sizes []int64) (*split, error) {
	le := binary.LittleEndian
	starts := make([]int64, len(sizes)+1)
	for i, n := range sizes {
		if n <= 0 {
			return nil, fmt.Errorf("part %d is empty", i+1)
		}
		starts[i+1] = starts[i] + n
	}
	n, size := len(sizes), starts[len(sizes)]
	// position is where off of part disk is, from the first byte, with room after it.
	position := func(disk uint32, off, room uint64) (int64, error) {
		if uint64(disk) >= uint64(n) {
			return 0, fmt.Errorf("a record in part %d of %d", uint64(disk)+1, n)
		}
		if off > uint64(sizes[disk]) || room > uint64(size-starts[disk])-off {
			return 0, fmt.Errorf("a record at %d of part %d, past it", off, disk+1)
		}
		return starts[disk] + int64(off), nil
	}

	base := max(0, size-endLen-maxComment-locator64Len)
	tail, err := readAt(r, base, size-base)
	if err != nil {
		return nil, err
	}
	at := findEnd(tail)
	if at < 0 {
		return nil, errors.New("no end record")
	}
	e := tail[at:]
	end := base + int64(at) // of the directory
	last, dirDisk := uint32(le16(e[4:])), uint32(le16(e[6:]))
	count, dirLen, dirOff := uint64(le16(e[10:])), uint64(le32(e[12:])), uint64(le32(e[16:]))
	if l := at - locator64Len; l >= 0 && bytes.HasPrefix(tail[l:], []byte(sigLocator64)) {
		loc := tail[l:]
		if d := le32(loc[16:]); uint64(d) != uint64(n) {
			return nil, fmt.Errorf("one of %d parts, not %d", d, n)
		}
		at64, err := position(le32(loc[4:]), le.Uint64(loc[8:]), end64Len)
		if err != nil {
			return nil, err
		}
		e64, err := readAt(r, at64, end64Len)
		if err != nil {
			return nil, err
		}
		if string(e64[:4]) != sigEnd64 || le.Uint64(e64[4:]) != uint64(base+int64(l)-at64-12) {
			return nil, errors.New("no zip64 end record where its locator says")
		}
		// What the end record says too must be the same.
		for _, v := range []struct{ is, max, want uint64 }{
			{uint64(last), max16, uint64(le32(e64[16:]))}, {uint64(dirDisk), max16, uint64(le32(e64[20:]))},
			{count, max16, le.Uint64(e64[32:])}, {dirLen, max32, le.Uint64(e64[40:])}, {dirOff, max32, le.Uint64(e64[48:])},
		} {
			if v.is != v.max && v.is != v.want {
				return nil, errors.New("the end records disagree")
			}
		}
		end = at64
		last, dirDisk = le32(e64[16:]), le32(e64[20:])
		count, dirLen, dirOff = le.Uint64(e64[32:]), le.Uint64(e64[40:]), le.Uint64(e64[48:])
	}
	if uint64(last)+1 != uint64(n) {
		return nil, fmt.Errorf("one of %d parts, not %d", uint64(last)+1, n)
	}
	dir, err := position(dirDisk, dirOff, dirLen)
	if err != nil {
		return nil, err
	}
	if dir+int64(dirLen) != end {
		return nil, errors.New("the directory does not end at the end record")
	}
	if dirLen > maxTail || count == 0 || count > dirLen/centralLen {
		return nil, fmt.Errorf("a directory of %d entries in %d bytes", count, dirLen)
	}
	b, err := readAt(r, dir, int64(dirLen))
	if err != nil {
		return nil, err
	}
	s := &split{dir: dir, size: size, entries: make([]central, count)}
	for i := range s.entries {
		if len(b) < centralLen || string(b[:4]) != sigCentral {
			return nil, fmt.Errorf("no directory entry %d", i+1)
		}
		nameEnd := centralLen + int(le16(b[28:]))
		extraEnd := nameEnd + int(le16(b[30:]))
		all := extraEnd + int(le16(b[32:]))
		if all > len(b) {
			return nil, fmt.Errorf("directory entry %d is cut short", i+1)
		}
		c := &s.entries[i]
		c.header, c.name = b[:all:all], string(b[centralLen:nameEnd])
		c.csize, c.usize = uint64(le32(b[20:])), uint64(le32(b[24:]))
		off, disk := uint64(le32(b[42:])), uint32(le16(b[34:]))
		if c.extra, err = wide(b[nameEnd:extraEnd], &c.usize, &c.csize, &off, &disk); err != nil {
			return nil, fmt.Errorf("%s: %w", c.name, err)
		}
		if c.at, err = position(disk, off, localLen); err != nil {
			return nil, fmt.Errorf("%s: %w", c.name, err)
		}
		if c.at >= dir || c.csize > uint64(dir-c.at) {
			return nil, fmt.Errorf("%s runs into the directory", c.name)
		}
		b = b[all:]
	}
	if len(b) != 0 {
		return nil, fmt.Errorf("%d bytes after the directory's %d entries", len(b), count)
	}
	return s, nil
}

// wide replaces those of an entry's values that are all ones by its zip64 field's, and returns
// the other fields. off and disk are nil for a local header, which has none.
func wide(extra []byte, usize, csize, off *uint64, disk *uint32) (rest []byte, err error) {
	var vs []*uint64
	for _, v := range []*uint64{usize, csize, off} {
		if v != nil && *v == max32 {
			vs = append(vs, v)
		}
	}
	wideDisk := disk != nil && *disk == max16
	found := false
	for len(extra) >= 4 {
		n := 4 + int(le16(extra[2:]))
		if n > len(extra) {
			break
		}
		f := extra[4:n]
		if le16(extra) != 1 || found {
			rest = append(rest, extra[:n]...)
			extra = extra[n:]
			continue
		}
		found = true
		for _, v := range vs {
			if len(f) < 8 {
				return nil, errors.New("its zip64 field is short")
			}
			*v, f = binary.LittleEndian.Uint64(f), f[8:]
		}
		if wideDisk {
			if len(f) < 4 {
				return nil, errors.New("its zip64 field is short")
			}
			*disk = le32(f)
		}
		extra = extra[n:]
	}
	if !found && (len(vs) > 0 || wideDisk) {
		return nil, errors.New("no zip64 field")
	}
	return append(rest, extra...), nil
}

// plain is a zip of one part with s's entries, which archive/zip reads: r up to the
// directory, and that with offsets from the first byte.
func (s *split) plain(r io.ReaderAt) (io.ReaderAt, int64, error) {
	le := binary.LittleEndian
	var d []byte
	for _, c := range s.entries {
		h := bytes.Clone(c.header[:centralLen])
		z := make([]byte, 4, 28)
		put := func(at int, v uint64) {
			le.PutUint32(h[at:], uint32(min(v, max32)))
			if v >= max32 {
				z = le.AppendUint64(z, v)
			}
		}
		put(24, c.usize)
		put(20, c.csize)
		put(42, uint64(c.at))
		le.PutUint16(h[34:], 0)
		extra := c.extra
		if len(z) > 4 {
			le.PutUint16(z, 1)
			le.PutUint16(z[2:], uint16(len(z)-4))
			extra = append(z, extra...)
		}
		if len(extra) > max16 {
			return nil, 0, fmt.Errorf("%s: %d bytes of extra fields", c.name, len(extra))
		}
		le.PutUint16(h[30:], uint16(len(extra)))
		d = append(append(append(d, h...), c.name...), extra...)
		d = append(d, c.header[len(c.header)-int(le16(c.header[32:])):]...)
	}
	n, dirLen := uint64(len(s.entries)), uint64(len(d))
	end64 := uint64(s.dir) + dirLen
	d = append(d, sigEnd64...)
	d = le.AppendUint64(d, end64Len-12)
	d = append(d, 45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	for _, v := range []uint64{n, n, dirLen, uint64(s.dir)} {
		d = le.AppendUint64(d, v)
	}
	d = append(append(d, sigLocator64...), 0, 0, 0, 0)
	d = append(le.AppendUint64(d, end64), 1, 0, 0, 0)
	d = append(append(d, sigEnd...), 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0)
	return &redirected{r, s.dir, d}, s.dir + int64(len(d)), nil
}

// redirected is r up to at, and then tail.
type redirected struct {
	r    io.ReaderAt
	at   int64
	tail []byte
}

func (v *redirected) ReadAt(p []byte, off int64) (n int, err error) {
	if off < v.at {
		k := min(int64(len(p)), v.at-off)
		if n, err = v.r.ReadAt(p[:k], off); int64(n) < k {
			return n, cmp.Or(err, io.ErrUnexpectedEOF)
		}
	}
	if n == len(p) {
		return n, nil
	}
	m, err := bytes.NewReader(v.tail).ReadAt(p[n:], off+int64(n)-v.at)
	return n + m, err
}

// open is obj's directory: that of a split zip if obj is known to be parts that make one.
func open(obj reassemble.Object) (*zip.Reader, error) {
	var why error
	if p, ok := obj.(reassemble.Parted); ok {
		for _, sizes := range p.Parts() {
			s, err := openSplit(obj, sizes)
			if err != nil {
				why = cmp.Or(why, err)
				continue
			}
			r, n, err := s.plain(obj)
			if err != nil {
				return nil, err
			}
			return zip.NewReader(r, n)
		}
	}
	head := make([]byte, len(sigSplit))
	if _, err := obj.ReadAt(head, 0); err != nil && err != io.EOF {
		return nil, err
	}
	if string(head) == sigSplit {
		return nil, cmp.Or(why, errPart)
	}
	return zip.NewReader(obj, obj.Size())
}

// CheckParts takes only a zip made in these parts: one cut up afterwards says it is one part.
// The proof is that every byte is the marker's, an entry's or the directory's, and that each
// entry is as the directory says and inflates to its size and CRC-32. So an entry encrypted, or
// compressed by another method than deflate, is refused.
func (Analyzer) CheckParts(r io.ReaderAt, sizes []int64) (proof func(io.Reader) error, _ error) {
	if len(sizes) < 2 {
		return nil, errors.New("not parts: one file")
	}
	s, err := openSplit(r, sizes)
	if err != nil {
		return nil, err
	}
	for _, c := range s.entries {
		if c.flags()&(flagEncrypted|flagStrong) != 0 {
			return nil, fmt.Errorf("%s is encrypted: its content cannot be checked", c.name)
		}
		if m := c.method(); m != zip.Store && m != zip.Deflate {
			return nil, fmt.Errorf("%s: method %d: its content cannot be checked", c.name, m)
		}
	}
	sort.Slice(s.entries, func(i, j int) bool { return s.entries[i].at < s.entries[j].at })
	return s.prove, nil
}

func (s *split) prove(r io.Reader) error {
	in := &counted{r: bufio.NewReaderSize(r, 256<<10)}
	marker := make([]byte, len(sigSplit))
	if _, err := io.ReadFull(in, marker); err != nil {
		return err
	}
	if string(marker) != sigSplit {
		return errors.New("it does not start with the split marker")
	}
	var inflate io.ReadCloser
	for i, c := range s.entries {
		next := s.dir
		if i+1 < len(s.entries) {
			next = s.entries[i+1].at
		}
		if err := c.prove(in, next, &inflate); err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
	}
	return nil
}

// prove reads c from in, at its local header, to next, which it must end at.
func (c *central) prove(in *counted, next int64, inflate *io.ReadCloser) error {
	if in.n != c.at {
		return fmt.Errorf("its header is at %d, not %d", c.at, in.n)
	}
	h := make([]byte, localLen)
	if _, err := io.ReadFull(in, h); err != nil {
		return err
	}
	if string(h[:4]) != sigLocal {
		return errors.New("no local header")
	}
	name, extra := make([]byte, le16(h[26:])), make([]byte, le16(h[28:]))
	if _, err := io.ReadFull(in, name); err != nil {
		return err
	}
	if _, err := io.ReadFull(in, extra); err != nil {
		return err
	}
	// Flags, method, time and date; then what a descriptor may say instead.
	if string(name) != c.name || !bytes.Equal(h[6:14], c.header[8:16]) {
		return errors.New("its local header is another's")
	}
	usize, csize := uint64(le32(h[22:])), uint64(le32(h[18:]))
	described := c.flags()&flagDescribed != 0
	if _, err := wide(extra, &usize, &csize, nil, nil); err != nil && !described {
		return err
	}
	if !described && (usize != c.usize || csize != c.csize || le32(h[14:]) != c.crc()) {
		return errors.New("its local header has another size or CRC")
	}

	data := bufio.NewReader(io.LimitReader(in, int64(c.csize)))
	var plain io.Reader = data
	if c.method() == zip.Deflate {
		if *inflate == nil {
			*inflate = flate.NewReader(data)
		} else if err := (*inflate).(flate.Resetter).Reset(data, nil); err != nil {
			return err
		}
		plain = *inflate
	}
	sum := crc32.NewIEEE()
	n, err := io.Copy(sum, io.LimitReader(plain, int64(min(c.usize, 1<<62))+1))
	if err != nil {
		return err
	}
	if uint64(n) != c.usize || sum.Sum32() != c.crc() {
		return errors.New("its content has another size or CRC")
	}
	if _, err := data.ReadByte(); err != io.EOF {
		return cmp.Or(err, errors.New("bytes after its stream"))
	}

	gap := next - in.n
	if !described {
		if gap != 0 {
			return fmt.Errorf("%d bytes after it", gap)
		}
		return nil
	}
	if !slices.Contains([]int64{12, 16, 20, 24}, gap) {
		return fmt.Errorf("%d bytes after it, no descriptor", gap)
	}
	d := make([]byte, gap)
	if _, err := io.ReadFull(in, d); err != nil {
		return err
	}
	le := binary.LittleEndian
	var want []byte
	if gap%8 == 0 {
		want = append(want, sigDescriptor...)
	}
	want = le.AppendUint32(want, c.crc())
	if gap >= 20 {
		want = le.AppendUint64(le.AppendUint64(want, c.csize), c.usize)
	} else {
		want = le.AppendUint32(le.AppendUint32(want, uint32(c.csize)), uint32(c.usize))
	}
	if !bytes.Equal(d, want) {
		return errors.New("its descriptor has another size or CRC")
	}
	return nil
}

// counted counts what is read of r.
type counted struct {
	r io.Reader
	n int64
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
