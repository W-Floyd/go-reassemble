// Package rif4 splits RIF4 files, those of a speech synthesizer's recorded voices, into the
// speech, which analyze/adpcm5 takes further, and the rest.
//
// They are RIFF but for the magic, and that chunks are padded to 4 bytes, not 2. In most,
// every chunk's name and text is XORed with 0xA9; sizes and what is not text are not. Of the
// chunks, VINF is keys and values, each ending in a zero, CODR the codec, here its number
// (10000) and the samples in a frame (128), and SPCH the speech. In other codecs speech
// cannot be encoded again from what it decodes to: a file of it stays whole.
package rif4

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/adpcm5"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "rif4", Version: 1}

// Speech is the name the speech is listed by: a file gives it none.
const Speech = "speech.wav"

const (
	mask  = 0xA9
	codec = "\x10\x27\x80\x00"

	headerLen = 12
	maxInfo   = 64 << 10
	maxRest   = 256 << 20 // read to memory
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func unmask(b []byte, x byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = c ^ x
	}
	return out
}

// maskOf is what head's text is XORed with.
func maskOf(head []byte) (x byte, ok bool) {
	if len(head) < headerLen {
		return 0, false
	}
	for _, x := range []byte{mask, 0} {
		if string(unmask(head[:4], x)) == "RIF4" {
			return x, true
		}
	}
	return 0, false
}

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	_, ok := maskOf(head)
	return ok && int64(binary.LittleEndian.Uint32(head[4:]))+8 == size
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	h := make([]byte, headerLen)
	if _, err := obj.ReadAt(h, 0); err != nil {
		return nil, err
	}
	x, ok := maskOf(h)
	if !ok {
		return nil, errors.New("no RIF4 magic")
	}
	read := func(off, n int64) ([]byte, error) {
		b := make([]byte, n)
		if _, err := obj.ReadAt(b, off); err != nil && err != io.EOF {
			return nil, err
		}
		return b, nil
	}
	var rate uint32
	var coded bool
	var at, n int64 // the speech
	for off := int64(headerLen); off < size; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if size-off < 8 {
			return nil, fmt.Errorf("a chunk cut short at %d", off)
		}
		c, err := read(off, 8)
		if err != nil {
			return nil, err
		}
		body, k := off+8, int64(binary.LittleEndian.Uint32(c[4:]))
		if k > size-body {
			return nil, fmt.Errorf("the chunk at %d runs past the end", off)
		}
		switch string(unmask(c[:4], x)) {
		case "VINF":
			if k > maxInfo {
				return nil, fmt.Errorf("%d bytes of VINF", k)
			}
			b, err := read(body, k)
			if err != nil {
				return nil, err
			}
			rate = frequency(unmask(b, x))
		case "CODR":
			if k == int64(len(codec)) {
				b, err := read(body, k)
				if err != nil {
					return nil, err
				}
				coded = string(b) == codec
			}
		case "SPCH":
			if n > 0 {
				return nil, errors.New("more than one SPCH")
			}
			at, n = body, k
		}
		off = body + (k+3)&^3
	}
	if !coded || n == 0 {
		return nil, nil
	}
	if rate == 0 || n%adpcm5.FrameLen != 0 {
		return nil, fmt.Errorf("%d bytes of speech at %d Hz", n, rate)
	}
	if size-n > maxRest {
		return nil, fmt.Errorf("%d bytes besides the speech", size-n)
	}
	hint := reassemble.Hint{Path: Speech, Kind: adpcm5.Kind(rate), Synthetic: true}
	speech := emit.ChildAsync(io.NewSectionReader(obj, at, n), hint)
	var b splice.Builder
	before, err := read(0, at)
	if err != nil {
		return nil, err
	}
	after, err := read(at+n, size-at-n)
	if err != nil {
		return nil, err
	}
	b.Literal(before)
	b.Entry(b.Pending(speech, n), reassemble.Entry{Path: hint.Path, Kind: hint.Kind})
	b.Literal(after)
	return b.Finish(emit)
}

// frequency is the value of Freq in VINF's text, 0 if it has none.
func frequency(text []byte) uint32 {
	f := bytes.Split(text, []byte{0})
	for i := 0; i+1 < len(f); i += 2 {
		if string(f[i]) == "Freq" {
			n, _ := strconv.ParseUint(string(f[i+1]), 10, 32)
			return uint32(n)
		}
	}
	return 0
}
