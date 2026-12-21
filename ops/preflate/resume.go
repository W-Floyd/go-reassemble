package preflate

/*
#include "ffi/preflate_ffi.h"
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Params are the parameters a stream's first chunk estimated, which every later chunk is
// predicted with: what analyzers resumed mid-stream share.
type Params struct{ p *C.pf_params }

// Free releases p.
func (p Params) Free() { C.pf_params_free(p.p) }

// Analyzer analyzes a deflate stream's chunks, from its start or from a block boundary
// (Resume), each chunk recompressed and compared with the stream as it goes (verify), on a
// thread behind the analysis: the part of a stream analyzed apart checks itself.
type Analyzer struct {
	a    *C.pf_analyzer
	cost int64 // charged to native
}

// NewAnalyzer is an analyzer from a stream's start; parallel spreads each chunk's
// prediction across a thread a core. It waits for its share of SetMemory's budget, held
// until Free.
func NewAnalyzer(verify, parallel bool) *Analyzer {
	n := cost(ChunkPlain, verify, -1)
	native.acquire(n)
	return &Analyzer{C.pf_analyzer_new(C.size_t(ChunkPlain), cbool(verify), cbool(parallel)), n}
}

// Resume is an analyzer at the block boundary skipBits into the next data it is given
// (Warm first), position bytes into the stream's plain text, after dict (at least its last
// 32 KiB). It waits for its share of SetMemory's budget, held until Free.
func Resume(p Params, verify, parallel bool, dict []byte, position uint64, skipBits uint) *Analyzer {
	n := cost(ChunkPlain, verify, -1)
	native.acquire(n)
	return &Analyzer{C.pf_analyzer_resume(p.p, C.size_t(ChunkPlain), cbool(verify), cbool(parallel),
		ptr(dict), C.size_t(len(dict)), C.uint64_t(position), C.uint32_t(skipBits)), n}
}

func cbool(b bool) C.int {
	if b {
		return 1
	}
	return 0
}

// Free releases a.
func (a *Analyzer) Free() {
	C.pf_analyzer_free(a.a)
	native.release(a.cost)
}

// Params are those a's first chunk estimated, if it has analyzed one: a copy, to Free.
func (a *Analyzer) Params() (Params, bool) {
	p := C.pf_analyzer_params(a.a)
	return Params{p}, p != nil
}

// Warm parses data, the blocks from where a resumed to the boundary its first chunk starts
// at (data ends with the byte holding it), filling its predictor from them. It returns the
// bytes they took: the chunk starts there, SkipBits into the byte.
func (a *Analyzer) Warm(data []byte) (int, error) {
	var consumed C.size_t
	var e C.pf_buf
	if call(func() C.int { return C.pf_analyzer_warm(a.a, ptr(data), C.size_t(len(data)), &consumed, &e) }) != 0 {
		return 0, errors.New("preflate: " + string(take(e)))
	}
	return int(consumed), nil
}

// Finish waits for the checks of the chunks analyzed so far, which run behind the analysis:
// a Range stopping before the stream's end must Finish before its last chunk is trusted.
// Ending the stream waits for them already.
func (a *Analyzer) Finish() error {
	var e C.pf_buf
	if C.pf_analyzer_finish(a.a, &e) != 0 {
		return errors.New("preflate: " + string(take(e)))
	}
	return nil
}

// SkipBits is how far into the byte after the stream analyzed so far a has read.
func (a *Analyzer) SkipBits() uint { return uint(C.pf_analyzer_skip_bits(a.a)) }

// Range analyzes r's stream from byte start, where a stands, to the block boundary skip
// bits into byte end (end < 0: to the stream's end), appending its frames to frames and its
// plain text to plain, and, if starts is not nil, where each frame starts to *starts: Plain
// and Corr counted from what this call writes, Byte from r's start. It returns where it
// stopped and whether the stream ended there; stopping before the end, Finish.
func (a *Analyzer) Range(r io.ReaderAt, size, start, end int64, skip uint, frames, plain io.Writer, starts *[]Frame) (int64, bool, error) {
	var plainN, corrN int64
	limit := size
	if end >= 0 {
		limit = min(size, end+int64(min(skip, 1)))
	}
	n := start
	window := min(limit-start, 16<<20)
	buf := make([]byte, window)
	for {
		if end >= 0 && n == end && a.SkipBits() == skip {
			return n, false, nil
		}
		if n >= limit {
			return n, false, fmt.Errorf("preflate: no boundary at bit %d of byte %d, reached byte %d bit %d", skip, end, n, a.SkipBits())
		}
		data := buf[:min(window, limit-n)]
		if _, err := r.ReadAt(data, n); err != nil && err != io.EOF {
			return n, false, err
		}
		fs := Frame{Plain: plainN, Corr: corrN, Byte: n, SkipBits: uint8(a.SkipBits()), Boundary: data[0]}
		var corr, e C.pf_buf
		var p *C.uint8_t
		var plen, consumed C.size_t
		var done C.int
		switch call(func() C.int {
			return C.pf_analyzer_feed(a.a, ptr(data), C.size_t(len(data)), &corr, &p, &plen, &consumed, &done, &e)
		}) {
		case 0:
		case 2: // no whole block in the window: widen it
			if int64(len(data)) == limit-n {
				return n, false, errors.New("preflate: the range ends inside a block")
			}
			window *= 2
			buf = make([]byte, window)
			continue
		case 3:
			return n, false, ErrBlockTooBig
		default:
			return n, false, errors.New("preflate: " + string(take(e)))
		}
		c := take(corr)
		text := lent(p, plen)
		if consumed == 0 && len(text) == 0 && done == 0 {
			return n, false, errors.New("preflate: no progress")
		}
		n += int64(consumed)
		if starts != nil {
			*starts = append(*starts, fs)
		}
		head := binary.AppendUvarint(binary.AppendUvarint(nil, uint64(len(text))), uint64(len(c)))
		frames.Write(head)
		frames.Write(c)
		plain.Write(text)
		plainN += int64(len(text))
		corrN += int64(len(head) + len(c))
		if done != 0 {
			return n, true, nil
		}
	}
}
