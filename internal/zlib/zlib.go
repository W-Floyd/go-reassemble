// Package zlib recreates streams zlib made byte for byte, through go-deflate's port of it:
// Go's compress/flate and klauspost's encode the same plain text differently. A stream it
// reproduces needs no preflate corrections, which cost a stream 24-38 bytes even when nothing
// needs correcting: a map database's 1.5 million row blobs, all zlib -6, would pay about 45 MB
// in them.
//
// The release is pinned to 1.3.1, whose C recipes were first made with.
package zlib

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"slices"

	"github.com/W-Floyd/go-deflate/inflate"
	"github.com/W-Floyd/go-deflate/zlib"
)

// Params are deflateInit2's: Level 0-9; WindowBits 8..15 for a zlib stream, -8..-15 for raw
// deflate, 16+ for gzip; MemLevel 1-9; Strategy 0 (default), 1 filtered, 2 Huffman only,
// 3 RLE, 4 fixed.
type Params struct {
	Level      int `json:"level"`
	WindowBits int `json:"windowBits"`
	MemLevel   int `json:"memLevel"`
	Strategy   int `json:"strategy"`
}

// Default is zlib's compress2 at level 6: a zlib stream, 32 KiB window, memLevel 8.
var Default = Params{Level: 6, WindowBits: 15, MemLevel: 8, Strategy: 0}

func (p Params) params() (zlib.Params, error) {
	z := zlib.Params{Level: p.Level, WindowBits: p.WindowBits, MemLevel: p.MemLevel, Strategy: p.Strategy, Release: 0x1310}
	if p.MemLevel == 0 { // go-deflate's default, and not zlib's
		return z, fmt.Errorf("zlib: settings %+v", p)
	}
	if err := z.Check(); err != nil {
		return z, fmt.Errorf("zlib: settings %+v: %w", p, err)
	}
	return z, nil
}

// Encoder compresses incrementally: what Identify races.
type Encoder struct {
	w    *zlib.Writer
	emit func([]byte) bool
}

func NewEncoder(p Params) (*Encoder, error) {
	z, err := p.params()
	if err != nil {
		return nil, err
	}
	z.Room = 64 << 10 // at level 0 the room for output decides the blocks
	e := new(Encoder)
	e.w, err = zlib.NewWriter((*emitter)(e), z)
	return e, err
}

type emitter Encoder

var errStopped = errors.New("zlib: stopped")

func (e *emitter) Write(p []byte) (int, error) {
	if !e.emit(p) {
		return 0, errStopped
	}
	return len(p), nil
}

// Write compresses p, finishing the stream if finish, and calls emit with the output it
// gives, lent for the call; emit returning false stops it.
func (e *Encoder) Write(p []byte, finish bool, emit func([]byte) bool) error {
	e.emit = emit
	flush := zlib.NoFlush
	if finish {
		flush = zlib.Finish
	}
	if err := e.w.WriteFlush(p, flush); err != nil && err != errStopped {
		return err
	}
	return nil
}

func (e *Encoder) Close() {}

// Likely are the settings zlib is mostly used at, for a stream of window bits (negative:
// raw): its default level 6, then 9 and 1, at its default memLevel. Few enough to try on
// every stream: one that is none of them costs a first block each before preflate.
func Likely(window int) []Params {
	return []Params{{6, window, 8, 0}, {9, window, 8, 0}, {1, window, 8, 0}}
}

// Candidates are the settings worth trying for a stream of window bits (negative: raw):
// zlib's levels, its default first, at the default memLevel and the largest. Strategies
// other than the default are rare enough to leave to preflate.
func Candidates(window int) []Params {
	var ps []Params
	for _, l := range []int{6, 9, 1, 2, 3, 4, 5, 7, 8, 0} {
		for _, m := range []int{8, 9} {
			ps = append(ps, Params{Level: l, WindowBits: window, MemLevel: m})
		}
	}
	return ps
}

// chunk is how much plain text a candidate takes at a time before its output is compared.
const chunk = 64 << 10

// Identify returns the first of cands that compresses plain to exactly stream, trying them
// in turn, each dropped at its first wrong byte: a wrong one costs what it compressed before
// it diverged (at most its first block, which zlib emits whole), and a match is a byte-for-
// byte proof. In turn, not side by side: a race paid every candidate's state and, until
// the first block came out, every candidate's work.
func Identify(stream, plain []byte, cands []Params) (Params, bool, error) {
	for _, p := range cands {
		ok, err := matches(stream, plain, p)
		if err != nil {
			return Params{}, false, err
		}
		if ok {
			return p, true, nil
		}
	}
	return Params{}, false, nil
}

// matches reports whether p compresses plain to exactly stream, stopping at the first
// wrong byte.
func matches(stream, plain []byte, p Params) (bool, error) {
	e, err := NewEncoder(p)
	if err != nil {
		return false, nil // settings this zlib rejects match nothing
	}
	defer e.Close()
	pos, ok := 0, true
	emit := func(b []byte) bool {
		if pos+len(b) > len(stream) || !bytes.Equal(b, stream[pos:pos+len(b)]) {
			ok = false
			return false
		}
		pos += len(b)
		return true
	}
	for off := 0; ok; off += chunk {
		end := min(off+chunk, len(plain))
		if err := e.Write(plain[off:end], end == len(plain), emit); err != nil {
			return false, err
		}
		if end == len(plain) {
			break
		}
	}
	return ok && pos == len(stream), nil
}

// Deflater compresses whole inputs one after another.
type Deflater struct{ p zlib.Params }

func NewDeflater(p Params) (*Deflater, error) {
	z, err := p.params()
	if err != nil {
		return nil, err
	}
	return &Deflater{z}, nil
}

// Deflate compresses src as a stream of its own, appending to dst.
func (d *Deflater) Deflate(ctx context.Context, dst, src []byte) ([]byte, error) {
	return d.p.Compress(ctx, dst, src)
}

func (d *Deflater) Close() {}

// Deflate compresses src with p, appending to dst.
func Deflate(dst, src []byte, p Params) ([]byte, error) {
	z, err := p.params()
	if err != nil {
		return dst, err
	}
	return z.Compress(context.Background(), dst, src)
}

// Bound is the most deflateBound returns for n bytes at any settings (a gzip wrapper with
// no header fields included), without the stream it asks: setting one up cost as much as
// compressing a 4 KiB page.
func Bound(n int) int {
	fixed := n + n>>3 + n>>8 + n>>9 + 4
	stored := n + n>>5 + n>>7 + n>>11 + 7
	return max(fixed, stored) + 18
}

// Inflater decompresses whole zlib streams one after another.
type Inflater struct{}

func NewInflater() (*Inflater, error) { return &Inflater{}, nil }

// Inflate decompresses src, which must be exactly one zlib stream of at most max bytes,
// appending it to dst, and returns whether src was such a stream.
func (f *Inflater) Inflate(dst, src []byte, max int) ([]byte, bool) {
	out, used, err := f.InflatePrefix(dst, src, max)
	if err != nil || used != len(src) {
		return out[:len(dst)], false
	}
	return out, true
}

func (f *Inflater) Close() {}

var (
	// ErrShort is InflatePrefix's for a stream that runs past its src.
	ErrShort = errors.New("zlib: stream runs past the input")
	// ErrNotStream is InflatePrefix's for a src that does not begin with a zlib stream, or
	// one of more than max bytes.
	ErrNotStream = errors.New("zlib: not a zlib stream")
)

// InflatePrefix inflates the zlib stream src begins with, of at most max bytes, appending
// it to dst, and returns how many bytes of src it took.
func (f *Inflater) InflatePrefix(dst, src []byte, max int) ([]byte, int, error) {
	switch {
	case max < 0:
		return dst, 0, ErrNotStream
	case len(src) < 2:
		return dst, 0, ErrShort
	case src[0]&15 != 8 || src[0]>>4 > 7 || src[1]&0x20 != 0 || binary.BigEndian.Uint16(src)%31 != 0:
		return dst, 0, ErrNotStream
	}
	out, n, err := inflate.Decompress(dst, src[2:], max)
	switch {
	case err == io.ErrUnexpectedEOF || err == nil && len(src) < 2+n+4:
		return out[:len(dst)], 0, ErrShort
	case err != nil || adler32.Checksum(out[len(dst):]) != binary.BigEndian.Uint32(src[2+n:]):
		return out[:len(dst)], 0, ErrNotStream
	}
	return out, 2 + n + 4, nil
}

// DeflateEach compresses inputs lying end to end in src, input i ending at ends[i], each as
// a stream of its own, appending them end to end to dst; it returns dst and where each
// stream ends in it. It takes no context: its callers cancel between batches.
func (d *Deflater) DeflateEach(dst, src []byte, ends []int64) ([]byte, []int64, error) {
	if len(ends) == 0 {
		return dst, nil, nil
	}
	off, in := len(dst), int64(0)
	outs := make([]int64, len(ends))
	for i, e := range ends {
		var err error
		if dst, err = d.p.Compress(context.Background(), dst, src[in:e]); err != nil {
			return dst[:off], nil, err
		}
		outs[i], in = int64(len(dst)), e
	}
	return dst, outs, nil
}

// InflateEach inflates streams lying end to end in src, stream i ending at ends[i], each
// of at most maxes[i] bytes, appending their output end to end to dst; it returns dst and
// where each output ends in it, -1 for a stream that is not one whole zlib stream of at
// most its max (which adds nothing to dst); a negative max fails its stream.
func (f *Inflater) InflateEach(dst, src []byte, ends, maxes []int64) ([]byte, []int64) {
	if len(ends) == 0 {
		return dst, nil
	}
	total := 300 // inflate.Decompress wants some room past the output, or it grows dst
	for _, m := range maxes {
		total += int(max(m, 0))
	}
	dst = slices.Grow(dst, total)
	outs, in := make([]int64, len(ends)), int64(0)
	for i, e := range ends {
		var ok bool
		if dst, ok = f.Inflate(dst, src[in:e], int(maxes[i])); ok {
			outs[i] = int64(len(dst))
		} else {
			outs[i] = -1
		}
		in = e
	}
	return dst, outs
}
