package preflate

/*
#include "ffi/preflate_ffi.h"
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Index is a stream's frame index, preflate@1's third input: where each frame starts in the
// plain text, the corrections and the stream, so that a range of the stream is rebuilt from
// the frames that own it rather than from the start. Frame k owns the stream's bytes from
// its Byte up to the next frame's: a byte two frames share is the later one's, which
// completes it.
type Index struct {
	Resumable bool    // position-determined: a frame rebuilds from the 32 KiB of plain text before it
	Size      int64   // the stream's length
	Frames    []Frame // in stream order, the first at zero
}

// dictionary is the plain text before a frame that rebuilding from it reads.
const dictionary = 32 << 10

// indexMagic starts an encoded Index: its name and format version.
const indexMagic = "pfix\x01"

// Encode is x as preflate@1 stores it: the magic, uvarint flags (bit 0: Resumable), frame
// count and stream size, then per frame the uvarint deltas from the frame before of Plain,
// Corr and Byte, then SkipBits and Boundary as a byte each.
func (x Index) Encode() []byte {
	b := []byte(indexMagic)
	flags := uint64(0)
	if x.Resumable {
		flags = 1
	}
	b = binary.AppendUvarint(b, flags)
	b = binary.AppendUvarint(b, uint64(len(x.Frames)))
	b = binary.AppendUvarint(b, uint64(x.Size))
	var prev Frame
	for _, f := range x.Frames {
		b = binary.AppendUvarint(b, uint64(f.Plain-prev.Plain))
		b = binary.AppendUvarint(b, uint64(f.Corr-prev.Corr))
		b = binary.AppendUvarint(b, uint64(f.Byte-prev.Byte))
		b = append(b, f.SkipBits, f.Boundary)
		prev = f
	}
	return b
}

// ParseIndex decodes what Encode wrote, refusing an index whose frames are not in stream
// order or do not start at zero.
func ParseIndex(b []byte) (Index, error) {
	var x Index
	if len(b) < len(indexMagic) || string(b[:len(indexMagic)]) != indexMagic {
		return x, errors.New("preflate: not a frame index")
	}
	b = b[len(indexMagic):]
	next := func() (uint64, error) {
		v, k := binary.Uvarint(b)
		if k <= 0 {
			return 0, errors.New("preflate: frame index cut short")
		}
		b = b[k:]
		return v, nil
	}
	flags, err := next()
	if err != nil {
		return x, err
	}
	if flags > 1 {
		return x, fmt.Errorf("preflate: frame index flags %#x", flags)
	}
	x.Resumable = flags == 1
	count, err := next()
	if err != nil {
		return x, err
	}
	size, err := next()
	if err != nil {
		return x, err
	}
	x.Size = int64(size)
	if count == 0 || count > uint64(len(b))/5 { // a frame takes at least 5 bytes
		return x, fmt.Errorf("preflate: frame index of %d frames in %d bytes", count, len(b))
	}
	x.Frames = make([]Frame, count)
	var prev Frame
	for i := range x.Frames {
		var d [3]uint64
		for j := range d {
			if d[j], err = next(); err != nil {
				return x, err
			}
		}
		if len(b) < 2 {
			return x, errors.New("preflate: frame index cut short")
		}
		f := Frame{Plain: prev.Plain + int64(d[0]), Corr: prev.Corr + int64(d[1]), Byte: prev.Byte + int64(d[2]), SkipBits: b[0], Boundary: b[1]}
		b = b[2:]
		switch {
		case i == 0 && (f.Plain != 0 || f.Corr != 0 || f.Byte != 0 || f.SkipBits != 0):
			return x, errors.New("preflate: frame index does not start at zero")
		case i > 0 && (d[1] == 0 || d[2] == 0):
			return x, fmt.Errorf("preflate: frame %d does not follow the one before", i)
		case f.SkipBits > 7 || f.Byte >= x.Size:
			return x, fmt.Errorf("preflate: frame %d starts at bit %d of byte %d of %d", i, f.SkipBits, f.Byte, x.Size)
		}
		x.Frames[i], prev = f, f
	}
	if len(b) != 0 {
		return x, errors.New("preflate: bytes after the frame index")
	}
	return x, nil
}

// IndexOf is the index of a size-byte stream whose frames start at starts, given its framed
// corrections.
func IndexOf(size int64, starts []Frame, corrections []byte) (Index, error) {
	first, err := record(corrections, 0)
	if err != nil {
		return Index{}, err
	}
	return newIndex(size, starts, first)
}

// newIndex is the index of a size-byte stream whose frames start at starts, first being its
// first frame's corrections record.
func newIndex(size int64, starts []Frame, first []byte) (Index, error) {
	x := Index{Size: size, Frames: starts}
	if len(starts) < 2 {
		return x, nil // one frame: a range of it is rebuilt from the start anyway
	}
	ok, err := positionDetermined(first)
	x.Resumable = ok
	return x, err
}

// positionDetermined reports whether the stream whose first frame's corrections record is
// first can be rebuilt from mid-stream. preflate-rs decides from the parameters in the
// record, before it looks at the lead-in, so any 32 KiB stands in for one.
func positionDetermined(first []byte) (bool, error) {
	var rc *C.pf_recreator
	var e C.pf_buf
	lead := make([]byte, dictionary)
	switch C.pf_recreator_resume(C.size_t(PlainLimit), 0, ptr(first), C.size_t(len(first)), ptr(lead), C.size_t(len(lead)),
		C.uint64_t(len(lead)), 0, 0, &rc, &e) {
	case 0:
		C.pf_recreator_free(rc)
		return true, nil
	case 2:
		return false, nil
	default:
		return false, errors.New("preflate: " + string(take(e)))
	}
}

// record is the corrections record of the frame whose framing starts at off in corr.
func record(corr []byte, off int64) ([]byte, error) {
	if off < 0 || off >= int64(len(corr)) {
		return nil, fmt.Errorf("preflate: no frame at %d of %d bytes of corrections", off, len(corr))
	}
	b := corr[off:]
	_, a := binary.Uvarint(b)
	if a <= 0 {
		return nil, errors.New("preflate: corrections: bad framing")
	}
	clen, c := binary.Uvarint(b[a:])
	if c <= 0 || uint64(len(b)-a-c) < clen {
		return nil, errors.New("preflate: corrections: bad framing")
	}
	return b[a+c : a+c+int(clen)], nil
}
