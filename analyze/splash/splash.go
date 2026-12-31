// Package splash decomposes a "splash" image -- a boot splash partition whose
// header carries an explicit directory of named pictures -- into those pictures
// as a splice@1 of the members and the bytes around them. Each directory entry
// names one picture (a model's boot logo, an error screen) by offset and size;
// identical pictures dedup across images, and each is browsable under its own
// name rather than an anonymous offset.
//
// It is the named refinement of the generic carver: where carve finds embedded
// pictures by magic and names them by offset, splash reads the directory and
// names each by the directory's own label. A blob with no such directory falls
// through to carve.
//
// Layout, confirmed byte-for-byte against real images:
//
//	0x00   "splash\0\0"
//	0x08   entry count, uint32 little-endian
//	0x0c   reserved (observed zero; kept as literal residue, not relied on)
//	0x10   count entries, 52 bytes each:
//	         +0x00  name, 20 bytes, NUL-padded (e.g. "hyundai_1280x720")
//	         +0x14  offset, uint32 LE -- absolute, from the file start
//	         +0x18  size,   uint32 LE
//	         +0x1c  width,  uint32 LE
//	         +0x20  height, uint32 LE
//	         +0x24  reserved, uint32 LE
//	         +0x28  format tag, 4 bytes (e.g. "JPEG")
//	         +0x2c  8 bytes, observed zero
//	       Entries point past the directory, do not overlap, and need not tile:
//	       the padding between pictures and any trailing bytes stay literal.
package splash

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

const (
	magic      = "splash\x00\x00"
	headerSize = 0x10
	recSize    = 52
	nameLen    = 20
	// maxEntries bounds the directory a head is read to validate: a real splash
	// carries a few dozen pictures, so a count naming megabytes of table is
	// corrupt or crafted, not a directory to trust.
	maxEntries = 4096
)

// Entry is one directory record: a named picture at an absolute offset.
type Entry struct {
	Name          string
	Offset, Size  uint32
	Width, Height uint32
	Tag           string // format tag, e.g. "JPEG"
}

// Splash is a parsed directory, in table order.
type Splash struct {
	Entries []Entry
}

// recognize reports whether head, from a file of the given size, begins a
// splash image: the magic, a sane entry count whose whole directory is within
// head, and entries that each point past the directory into the file and do not
// overlap. Tiling is not required -- padding between pictures is residue.
func recognize(head []byte, size int64) bool {
	if len(head) < headerSize || !bytes.HasPrefix(head, []byte(magic)) {
		return false
	}
	count := binary.LittleEndian.Uint32(head[8:])
	if count == 0 || count > maxEntries {
		return false
	}
	tableEnd := int64(headerSize) + int64(count)*recSize
	if tableEnd > size || int64(len(head)) < tableEnd {
		return false
	}
	type span struct{ off, end int64 }
	spans := make([]span, 0, count)
	for i := uint32(0); i < count; i++ {
		o := headerSize + int(i)*recSize
		off := int64(binary.LittleEndian.Uint32(head[o+0x14:]))
		sz := int64(binary.LittleEndian.Uint32(head[o+0x18:]))
		if sz <= 0 || off < tableEnd || off+sz > size {
			return false
		}
		spans = append(spans, span{off, off + sz})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].off < spans[j].off })
	for i := 1; i < len(spans); i++ {
		if spans[i].off < spans[i-1].end {
			return false // overlapping pictures: not a directory we can tile exactly
		}
	}
	return true
}

// Parse reads the directory of the whole image data.
func Parse(data []byte) (*Splash, error) {
	if !recognize(data, int64(len(data))) {
		return nil, errors.New("splash: not a splash image")
	}
	le := binary.LittleEndian
	count := le.Uint32(data[8:])
	s := &Splash{}
	for i := uint32(0); i < count; i++ {
		o := headerSize + int(i)*recSize
		s.Entries = append(s.Entries, Entry{
			Name:   cstr(data[o : o+nameLen]),
			Offset: le.Uint32(data[o+0x14:]),
			Size:   le.Uint32(data[o+0x18:]),
			Width:  le.Uint32(data[o+0x1c:]),
			Height: le.Uint32(data[o+0x20:]),
			Tag:    cstr(data[o+0x28 : o+0x2c]),
		})
	}
	return s, nil
}

// Sorted is the entries ordered by Offset -- the byte-range order the splice
// walks, which the table order need not match.
func (s *Splash) Sorted() []Entry {
	out := append([]Entry(nil), s.Entries...)
	sort.Slice(out, func(i, j int) bool { return out[i].Offset < out[j].Offset })
	return out
}

// memberName is a picture's member name: a slug of its directory label plus an
// extension from its format tag, made unique against names already used. The
// label already encodes the model and resolution, so it reads far better than
// an offset -- but two entries can share a label, so a clash takes the offset.
func memberName(e Entry, used map[string]bool) string {
	base := slug(e.Name)
	ext := extFor(e.Tag)
	name := base + "." + ext
	if base == "" || used[name] {
		name = fmt.Sprintf("%s0x%06x.%s", prefix(base), e.Offset, ext)
	}
	used[name] = true
	return name
}

func prefix(base string) string {
	if base == "" {
		return ""
	}
	return base + "-"
}

func extFor(tag string) string {
	if strings.EqualFold(tag, "JPEG") || strings.EqualFold(tag, "JPG") {
		return "jpg"
	}
	if s := slug(tag); s != "" {
		return s
	}
	return "bin"
}

// slug lowercases a label and keeps only its name-safe runs, collapsing the
// rest to single '-' separators.
func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_':
			b.WriteByte(byte(r))
		case b.Len() > 0 && b.String()[b.Len()-1] != '-':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(bytes.TrimRight(b, " "))
}

// ID is the analyzer's op identity. The recipe op is splice.
var ID = reassemble.OpID{Name: "splash", Version: 1}

// Analyzer decomposes a splash image into its directory's named pictures.
type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "pictures analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return recognize(head, size)
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	data := make([]byte, size)
	if _, err := obj.ReadAt(data, 0); err != nil && err != io.EOF {
		return nil, err
	}
	s, err := Parse(data)
	if err != nil {
		return nil, err
	}
	var b splice.Builder
	var done int64
	literal := func(end int64) {
		if end > done {
			b.Literal(data[done:end])
			done = end
		}
	}
	used := make(map[string]bool)
	for _, e := range s.Sorted() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		literal(int64(e.Offset)) // the header, directory, and padding before this picture
		name := memberName(e, used)
		in := emit.ChildAsync(io.NewSectionReader(obj, int64(e.Offset), int64(e.Size)), reassemble.Hint{Path: name})
		b.Entry(b.Pending(in, int64(e.Size)), reassemble.Entry{Path: name})
		done = int64(e.Offset) + int64(e.Size)
	}
	literal(size) // trailing residue
	return b.Finish(emit)
}
