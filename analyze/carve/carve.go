// Package carve carves self-delimiting files embedded in an opaque blob out by
// their magic and own structure -- JPEG, PNG, ELF, and certificates and keys in
// DER or PEM -- as a splice@1 of the carved files and the bytes around them. It runs only on a file no
// structured analyzer claimed and whose head is not random (encrypted or
// densely compressed), where an embedded file would not be found anyway. The
// win is dedup: the same image or certificate embedded in many blobs (splash
// screens across models) is stored once, and is browsable.
//
// Carving stays byte-exact because each carved file's end is found from its own
// structure (JPEG to its EOI marker, PNG to its IEND chunk, ELF to the last thing its
// headers place, DER by its length, PEM to its END line), not guessed: the
// bytes around the carved files remain literal residue, so the splice rebuilds
// the blob exactly. A candidate that does not parse to a clean end is left in
// the residue.
package carve

import (
	"bytes"
	"cmp"
	"context"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image/jpeg"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "carve", Version: 1}

const (
	// KindRest is the kind of the bytes around the carved files.
	KindRest = "carve-rest"

	// maxScan bounds the blob this reads whole to scan; a larger opaque file
	// is left alone rather than buffered. Embedded assets live in small images
	// (a splash partition, a resource blob), not multi-hundred-MB dumps.
	maxScan = 128 << 20
	// minFile is the smallest blob worth scanning, and the smallest image or
	// ELF worth a member of its own; below it the splice index costs more than carving
	// saves. Certificates and keys are carved at any size, to be browsable.
	minFile = 1 << 10

	// random()'s gate, as cpioscan's: past a possible plain header the head's
	// bytes are judged uniform by chi-square.
	headLen = 64 << 10
	skipped = 4 << 10
	minHead = 16 << 10
	maxChi  = 400
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "files analyzed at once (ChildAsync)" }

// SniffsHintOnly: a head says nothing of what is embedded further in, and
// accepting all of them is no evidence of a format.
func (Analyzer) SniffsHintOnly() {}

// Sniff takes only a file no container gave a format: an embedded file within a
// known container is that container analyzer's to surface, not to carve blindly.
func (Analyzer) Sniff(_ []byte, size int64, hint reassemble.Hint) bool {
	return size >= minFile && size <= maxScan && hint.Kind == "" && hint.Kind != KindRest
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	if size > maxScan {
		return nil, nil
	}
	data := make([]byte, size)
	if err := readAt(obj, data, 0); err != nil {
		return nil, err
	}
	if random(data[:min(len(data), headLen)]) {
		return nil, nil
	}
	found, err := find(ctx, data)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	// A single file that is the whole blob is already stored as itself; carving
	// it to one member of the same bytes gains nothing.
	if len(found) == 1 && found[0].off == 0 && found[0].end == size {
		return nil, nil
	}

	var b splice.Builder
	rests := 0
	rest := func(off, end int64) error {
		if end <= off {
			return nil
		}
		if end-off > reassemble.MaxInline {
			hint := reassemble.Hint{Path: obj.Hint().Path + fmt.Sprintf("#rest-%d", rests), Kind: KindRest, Synthetic: true, Data: true}
			in := emit.ChildAsync(io.NewSectionReader(obj, off, end-off), hint)
			b.Entry(b.Pending(in, end-off), reassemble.Entry{Path: fmt.Sprintf("rest-%d", rests), Kind: KindRest})
			rests++
			return nil
		}
		b.Literal(data[off:end])
		return nil
	}
	at := int64(0)
	for _, f := range found {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := rest(at, f.off); err != nil {
			return nil, err
		}
		name := fmt.Sprintf("0x%06x.%s", f.off, f.ext)
		in := emit.ChildAsync(io.NewSectionReader(obj, f.off, f.end-f.off), reassemble.Hint{Path: name})
		b.Entry(b.Pending(in, f.end-f.off), reassemble.Entry{Path: name})
		at = f.end
	}
	if err := rest(at, size); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}

type file struct {
	off, end int64
	ext      string
}

// format is one file type carve can carve: its magic, and how to measure one's
// exact length from its own structure. Adding a type is one entry in formats --
// the scan, the splice and the residue handling below do not change.
type format struct {
	magic []byte
	min   int64 // the smallest worth carving
	// extent is the length and extension of the file b begins, or false.
	extent func(b []byte) (n int64, ext string, ok bool)
	// holds is whether a blob that is one such file is searched for files in it,
	// as a program is for its certificates, and not left whole, as an image is.
	holds bool
}

var formats = []format{
	{[]byte{0xff, 0xd8, 0xff}, minFile, jpegExtent, false},
	{[]byte("\x89PNG\r\n\x1a\n"), minFile, pngExtent, false},
	{[]byte(elf.ELFMAG), minFile, elfExtent, true},
	{[]byte(pemBegin), 0, pemExtent, false},
	{[]byte{derSequence}, 0, derExtent, false},
}

// strongMagic is the length from which a magic is itself evidence of a file:
// a shorter one turns up in any random head.
const strongMagic = 3

// find returns the embedded files in data, in order and apart -- one inside
// another's bytes is skipped, since the outer is carved whole. It jumps from
// one magic to the next rather than reading every offset.
func find(ctx context.Context, data []byte) ([]file, error) {
	var out []file
	// Each format's next magic, kept until passed: searched for afresh at every
	// candidate, a rare magic would be a scan to the end for each common one.
	next := make([]int, len(formats))
	for k, f := range formats {
		next[k] = indexFrom(data, 0, f.magic)
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		best := -1
		for k, at := range next {
			if at >= 0 && (best < 0 || at < next[best]) {
				best = k
			}
		}
		if best < 0 {
			return out, nil
		}
		j, f := next[best], formats[best]
		i := j + 1 // a false candidate: look past its first byte
		if n, ext, ok := f.extent(data[j:]); ok && n >= f.min && !(f.holds && n == int64(len(data))) {
			out = append(out, file{int64(j), int64(j) + n, ext})
			i = j + int(n) // do not scan a carved file's own bytes
		}
		for k, at := range next {
			if at >= 0 && at < i {
				next[k] = indexFrom(data, i, formats[k].magic)
			}
		}
	}
}

func indexFrom(data []byte, i int, sep []byte) int {
	if i >= len(data) {
		return -1
	}
	j := bytes.Index(data[i:], sep)
	if j < 0 {
		return -1
	}
	return i + j
}

// pngExtent is the length of the PNG that b starts with, walking its chunks to
// IEND and checking each chunk's CRC-32 so a stray signature in noise is not
// taken for one. ok is false if any chunk is malformed or IEND is never
// reached.
func pngExtent(b []byte) (int64, string, bool) {
	p := 8 // past the signature
	for {
		if p+8 > len(b) {
			return 0, "", false
		}
		clen := int(binary.BigEndian.Uint32(b[p:]))
		if clen < 0 || p+12+clen > len(b) || clen > len(b) {
			return 0, "", false
		}
		typ := b[p+4 : p+8]
		crcOff := p + 8 + clen
		if binary.BigEndian.Uint32(b[crcOff:]) != crc32.ChecksumIEEE(b[p+4:crcOff]) {
			return 0, "", false
		}
		p = crcOff + 4
		if string(typ) == "IEND" {
			return int64(p), "png", true
		}
	}
}

// jpegExtent is the length of the JPEG that b starts with, walking its markers
// to the EOI, as a decoder reads them. ok is false if a marker is malformed, or
// the stream never ends, or what is carved does not parse as a JPEG.
func jpegExtent(b []byte) (int64, string, bool) {
	p := 2 // past SOI
	for {
		// A marker is 0xFF then a code; fill 0xFF bytes may precede the code.
		if p+1 >= len(b) || b[p] != 0xff {
			return 0, "", false
		}
		m := b[p+1]
		for m == 0xff {
			p++
			if p+1 >= len(b) {
				return 0, "", false
			}
			m = b[p+1]
		}
		switch {
		case m == 0xd9: // EOI
			end := p + 2
			if _, err := jpeg.DecodeConfig(bytes.NewReader(b[:end])); err != nil {
				return 0, "", false
			}
			return int64(end), "jpg", true
		case m == 0x01 || m >= 0xd0 && m <= 0xd7: // TEM, RSTn: no payload
			p += 2
			continue
		}
		if p+4 > len(b) {
			return 0, "", false
		}
		seg := p + 2 + int(binary.BigEndian.Uint16(b[p+2:]))
		if seg > len(b) || seg <= p+2 {
			return 0, "", false
		}
		if m != 0xda { // not start of scan: skip the segment
			p = seg
			continue
		}
		// Entropy-coded data runs to the next marker that is neither a stuffed
		// 0xFF00 nor a restart (0xFFD0-D7).
		i := seg
		for {
			j := bytes.IndexByte(b[i:], 0xff)
			if j < 0 || i+j+1 >= len(b) {
				return 0, "", false
			}
			i += j
			n := b[i+1]
			if n == 0x00 || n >= 0xd0 && n <= 0xd7 {
				i += 2
				continue
			}
			p = i
			break
		}
	}
}

// random reports whether a file with this head is not worth scanning: past a
// possible plain header its bytes are uniform by chi-square, as encrypted or
// densely compressed bytes are, and an embedded file would not be found.
func random(head []byte) bool {
	if len(head) < skipped+minHead {
		return false
	}
	for _, f := range formats {
		if len(f.magic) >= strongMagic && bytes.Contains(head, f.magic) {
			return false // a magic is right here; scan it, however dense the rest
		}
	}
	if found, _ := find(context.Background(), head); len(found) > 0 {
		return false // a weak magic, but a whole file after it
	}
	var counts [256]int
	for _, c := range head[skipped:] {
		counts[c]++
	}
	want := float64(len(head)-skipped) / 256
	chi := 0.0
	for _, n := range counts {
		d := float64(n) - want
		chi += d * d / want
	}
	return chi < maxChi
}

func readAt(r io.ReaderAt, p []byte, off int64) error {
	if n, err := r.ReadAt(p, off); n < len(p) {
		return cmp.Or(err, io.ErrUnexpectedEOF)
	}
	return nil
}
