// Package lkrom decomposes a "TCSBLBS" LK ROM -- an ARM bootloader ROM whose
// header names 9 byte ranges that tile the image -- into those ranges as a
// splice@1 of the members and the image's own header. Each range is a boot
// component (a first-stage loader, an AArch64 secure monitor, a co-processor
// image, an LK-proper payload, and small descriptor blocks); shared components
// dedup across images.
//
// Layout, confirmed byte-for-byte against real decrypted images, not inferred
// from strings alone:
//
//	0x00   "ANDROID@TCSBLBS_" -- on some images these 16 bytes are instead a
//	       fixed ciphertext block (the magic encrypted under the image's class
//	       key), everything from 0x10 on left in the clear; such an image is
//	       recognized by its table structure, not the magic.
//	0x18   version tag, e.g. "V7  803X"
//	0x20   9 (offset uint64, size uint64) pairs, little-endian -- NOT
//	       necessarily in file order (a later slot can name an earlier byte
//	       range), but together they tile every byte from 0x200 to EOF with no
//	       gaps and no overlaps: sorted by offset, entry[i].Offset+entry[i].Size
//	       == entry[i+1].Offset, and the last entry ends exactly at EOF. The
//	       first 0x200 bytes (this header plus the table) aren't named by any
//	       entry.
package lkrom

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
	magic      = "ANDROID@TCSBLBS_" // not just "ANDROID@": a boot image starts "ANDROID@KERN"
	tableOff   = 0x20
	entryCount = 9
	entrySize  = 16 // one (uint64 offset, uint64 size) pair
	headerSize = 0x200
	// maxImage bounds what the magic-less structural check accepts as a
	// table's covered end: real images run ~1.5-2.1 MB, so a table claiming to
	// tile far past that is corrupt or crafted, not an image to recognize.
	// Only used without the magic anchor; the magic path has no size bound.
	maxImage = 64 << 20
	// tagScanWindow is how far into each entry a tag is looked for: a region's
	// own identifying tag isn't always its first bytes (a first-stage loader's
	// tag sits after a real ARM32 exception vector table).
	tagScanWindow = 256
	minTagLen     = 4
)

// Entry is one of the 9 (offset, size) pairs the table names, in table order
// (not sorted by offset -- see LKROM.Sorted).
type Entry struct {
	Offset, Size uint64
	TableIndex   int    // 0-8: this entry's slot in the on-disk table
	Tag          string // a short printable-ASCII run at this entry's own start, if any (e.g. "BL1C@...", "Ver:LB__"); empty if none
}

// LKROM is a parsed TCSBLBS image: its version tag and 9 table entries.
type LKROM struct {
	VersionTag string
	Entries    []Entry // table order; use Sorted for byte order
}

// IsLKROM reports whether data is a whole TCSBLBS LK ROM image. The canonical
// form starts with the ASCII magic; some images instead carry a ciphertext
// magic, so data whose 16 magic bytes are not an "ANDROID@..." prefix is
// accepted on its table structure alone -- a printable version tag at 0x18 and
// 9 entries that tile contiguously from 0x200 to EOF. A different "ANDROID@..."
// image (e.g. a boot image's "ANDROID@KERN") is never an LK ROM.
func IsLKROM(data []byte) bool { return recognize(data, int64(len(data))) }

// recognize reports whether head, from an image of the given size, begins a
// TCSBLBS LK ROM. size is the whole image's length (which head may not cover),
// so the magic-less path can require the table to tile exactly to EOF.
func recognize(head []byte, size int64) bool {
	if len(head) < tableOff+entryCount*entrySize {
		return false
	}
	if bytes.HasPrefix(head, []byte(magic)) {
		return true
	}
	if bytes.HasPrefix(head, []byte("ANDROID@")) {
		return false
	}
	if printableHead(head[0x18:tableOff]) == "" {
		return false
	}
	le := binary.LittleEndian
	type span struct{ off, sz uint64 }
	spans := make([]span, entryCount)
	for i := range spans {
		o := tableOff + i*entrySize
		spans[i] = span{le.Uint64(head[o:]), le.Uint64(head[o+8:])}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].off < spans[j].off })
	end := uint64(headerSize)
	for _, s := range spans {
		if s.off != end || s.sz == 0 || s.sz > maxImage {
			return false
		}
		end += s.sz
		if end > maxImage {
			return false
		}
	}
	return size > 0 && end == uint64(size)
}

// ParseLKROM reads the header and table of the whole image data, tagging each
// entry from its own first bytes (data must be the real image, not just a head
// buffer, for an entry past the header to be tagged).
func ParseLKROM(data []byte) (*LKROM, error) {
	if !IsLKROM(data) {
		return nil, errors.New("lkrom: not a TCSBLBS LK ROM image")
	}
	le := binary.LittleEndian
	lk := &LKROM{VersionTag: cstr(data[0x18:tableOff])}
	for i := 0; i < entryCount; i++ {
		off := tableOff + i*entrySize
		e := Entry{Offset: le.Uint64(data[off:]), Size: le.Uint64(data[off+8:]), TableIndex: i}
		// Compared as uint64: an offset >= 1<<63 casts to a negative int.
		if e.Offset < uint64(len(data)) {
			end := int(e.Offset) + tagScanWindow
			if end > len(data) {
				end = len(data)
			}
			e.Tag = findTag(data[e.Offset:end])
		}
		lk.Entries = append(lk.Entries, e)
	}
	return lk, nil
}

// Sorted is the 9 entries ordered by Offset -- the byte-range order, which is
// how the table tiles the file even though its on-disk order can differ.
func (lk *LKROM) Sorted() []Entry {
	out := append([]Entry(nil), lk.Entries...)
	sort.Slice(out, func(i, j int) bool { return out[i].Offset < out[j].Offset })
	return out
}

// Contiguous reports whether the sorted entries tile with no gaps or overlaps
// from the first entry's offset to the last's end -- the invariant on every
// real image.
func (lk *LKROM) Contiguous() bool {
	s := lk.Sorted()
	for i := 1; i < len(s); i++ {
		if s[i-1].Offset+s[i-1].Size != s[i].Offset {
			return false
		}
	}
	return true
}

// childName is a member's name for one table entry: a slug of its own found
// tag (e.g. "bl1c_tcc803x") if it has one, otherwise its byte range -- always
// unique, always meaningful even where no tag was found.
func childName(e Entry) string {
	if e.Tag != "" {
		var b strings.Builder
		for _, r := range strings.ToLower(e.Tag) {
			switch {
			case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
				b.WriteRune(r)
			case b.Len() > 0 && b.String()[b.Len()-1] != '_':
				b.WriteByte('_')
			}
			if b.Len() >= 16 {
				break
			}
		}
		if s := strings.Trim(b.String(), "_"); s != "" {
			return s + ".bin"
		}
	}
	return fmt.Sprintf("0x%06x-0x%06x.bin", e.Offset, e.Offset+e.Size)
}

// findTag is the first run of printable ASCII (len >= minTagLen) in b, never
// bridging a NUL back into more printable content: binary regions routinely
// have isolated zero bytes between unrelated printable-looking bytes.
func findTag(b []byte) string {
	for i := 0; i < len(b); i++ {
		if b[i] == 0 || b[i] < 0x20 || b[i] >= 0x7f {
			continue
		}
		n := i
		for n < len(b) && b[n] >= 0x20 && b[n] < 0x7f {
			n++
		}
		if n-i >= minTagLen {
			return string(b[i:n])
		}
		for n < len(b) && b[n] == 0 {
			n++
		}
		i = n - 1
	}
	return ""
}

// printableHead is the run of printable ASCII (or embedded NULs) at b[0],
// trimmed of trailing NULs. For the version tag, which is at a fixed offset.
func printableHead(b []byte) string {
	n := 0
	for n < len(b) && (b[n] == 0 || b[n] >= 0x20 && b[n] < 0x7f) {
		n++
	}
	return string(bytes.TrimRight(b[:n], "\x00"))
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// ID is the analyzer's op identity. The recipe op is splice.
var ID = reassemble.OpID{Name: "lkrom", Version: 1}

// Analyzer decomposes a TCSBLBS LK ROM into its 9 table entries.
type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "members analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return recognize(head, size)
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	data := make([]byte, size)
	if _, err := obj.ReadAt(data, 0); err != nil && err != io.EOF {
		return nil, err
	}
	lk, err := ParseLKROM(data)
	if err != nil {
		return nil, err
	}
	sorted := lk.Sorted()
	// The members must tile the image, or the splice would not rebuild it
	// byte-exact; recognize already required this, but a magic image reaches
	// here without that check, so guard it rather than emit a bad proposal.
	if !lk.Contiguous() || sorted[0].Offset != headerSize || sorted[len(sorted)-1].Offset+sorted[len(sorted)-1].Size != uint64(size) {
		return nil, errors.New("lkrom: table does not tile the image")
	}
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
	for _, e := range sorted {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := literal(int64(e.Offset)); err != nil { // the 0x200 header before the first entry
			return nil, err
		}
		name := childName(e)
		in := emit.ChildAsync(io.NewSectionReader(obj, int64(e.Offset), int64(e.Size)), reassemble.Hint{Path: name})
		b.Entry(b.Pending(in, int64(e.Size)), reassemble.Entry{Path: name})
		done = int64(e.Offset + e.Size)
	}
	if err := literal(size); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}
