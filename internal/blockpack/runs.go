package blockpack

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
)

const (
	// MaxBlock is the most a compressed run may hold: it is compressed in memory.
	MaxBlock = 1 << 20
	// MaxRuns bounds the runs input, in bytes, which a build holds in memory.
	MaxRuns = 1 << 30

	runLen    = 16
	sourceLen = 16
	files     = 2 // the first input that is a file
)

// Source is Len bytes of input Input, from Off on.
type Source struct {
	Off        int64
	Input, Len uint32
}

// Run says the output has, at Off, what From hold, end to end: compressed as one stream to
// Packed bytes, or as they are if Packed is 0. A block of the ends of many files has as many.
type Run struct {
	Off    int64
	Packed uint32
	From   []Source
}

// EncodeRuns is the runs input: for each run its Off, Packed, and how many From has, then
// each of From's Off, Input and Len; little-endian, Off of 8 bytes and the others of 4.
func EncodeRuns(runs []Run) []byte {
	le := binary.LittleEndian
	n := 0
	for _, r := range runs {
		n += runLen + sourceLen*len(r.From)
	}
	b := make([]byte, 0, n)
	for _, r := range runs {
		b = le.AppendUint64(b, uint64(r.Off))
		b = le.AppendUint32(b, r.Packed)
		b = le.AppendUint32(b, uint32(len(r.From)))
		for _, s := range r.From {
			b = le.AppendUint64(b, uint64(s.Off))
			b = le.AppendUint32(b, s.Input)
			b = le.AppendUint32(b, s.Len)
		}
	}
	return b
}

// CheckRuns checks the sizes of inputs [residue, runs, files...] of a file of size bytes.
func CheckRuns(inputs []int64, size int64) error {
	switch {
	case len(inputs) < files:
		return fmt.Errorf("want inputs [residue, runs, files...], got %d", len(inputs))
	case inputs[0] > size:
		return fmt.Errorf("residue of %d bytes for a %d-byte file", inputs[0], size)
	case inputs[1] > MaxRuns:
		return fmt.Errorf("runs of %d bytes", inputs[1])
	}
	return nil // the runs are checked as they are read
}

// ReadRuns lays out an output of size bytes from inputs [residue, runs, files...].
func ReadRuns(inputs []reassemble.Input, size int64) (*Plan, error) {
	r, err := inputs[1].Open()
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	p := new(Plan)
	var from []reassemble.Segment
	for i := 0; len(b) > 0; i++ {
		if len(b) < runLen {
			return nil, errors.New("the runs are cut short")
		}
		off, packed, n := int64(le.Uint64(b)), le.Uint32(b[8:]), int64(le.Uint32(b[12:]))
		b = b[runLen:]
		if n == 0 || n > int64(len(b)/sourceLen) {
			return nil, fmt.Errorf("run %d of %d sources", i, n)
		}
		from = from[:0]
		var plain int64
		for range n {
			s := reassemble.Segment{Input: int64(le.Uint32(b[8:])), Off: int64(le.Uint64(b)), Len: int64(le.Uint32(b[12:]))}
			b = b[sourceLen:]
			switch {
			case s.Input < files || s.Input >= int64(len(inputs)):
				return nil, fmt.Errorf("run %d: no file %d", i, s.Input)
			case s.Len == 0 || s.Off < 0 || s.Off > inputs[s.Input].Size()-s.Len:
				return nil, fmt.Errorf("run %d: %d bytes at %d of input %d", i, s.Len, s.Off, s.Input)
			}
			plain += s.Len
			from = append(from, s)
		}
		out := plain
		if packed > 0 {
			out = int64(packed)
		}
		switch {
		case packed > 0 && plain > MaxBlock:
			return nil, fmt.Errorf("run %d is of %d bytes", i, plain)
		case off < 0 || off > size || out > size-off:
			return nil, fmt.Errorf("run %d is past the file", i)
		}
		if err := p.Skip(off); err != nil {
			return nil, err
		}
		if packed > 0 {
			p.Block(int(packed), 0, from...)
			continue
		}
		for _, s := range from {
			p.Copy(s)
		}
	}
	return p, p.Finish(size, inputs[0].Size())
}
