// Package zlib is the reference zlib, compiled in through cgo, to recreate
// streams zlib made byte for byte: Go's compress/flate and klauspost's encode the same
// plain text differently. A stream it reproduces needs no preflate corrections, which cost
// a stream 24-38 bytes even when nothing needs correcting: a map database's 1.5 million
// row blobs, all zlib -6, would pay about 45 MB in them.
//
// The sources are zlib 1.3.1's deflate and inflate (zlib-1.3.1.tar.gz, SHA-256 9a93b2b7dfdac77c
// eba5a558a580e74667dd6fede4585b91eefb60f03b72df23), with LICENSE: pinned, like preflate,
// because a recipe that names its parameters is only as good as the encoder that rebuilds
// it. Inflate needs no pinning (any correct decoder agrees); it is here for speed, about
// three times Go's.
package zlib

/*
#cgo CFLAGS: -O3 -DHAVE_UNISTD_H
#include <stdlib.h>
#include "zlib.h"

// deflate compresses src into dst (cap bytes) in one call, returning the length written,
// or a negative zlib error.
static long zdeflate(unsigned char *dst, unsigned long cap, const unsigned char *src,
		unsigned long n, int level, int windowBits, int memLevel, int strategy) {
	z_stream s = {0};
	int r = deflateInit2(&s, level, Z_DEFLATED, windowBits, memLevel, strategy);
	if (r != Z_OK) return r;
	s.next_in = (unsigned char *)src;
	s.avail_in = n;
	s.next_out = dst;
	s.avail_out = cap;
	r = deflate(&s, Z_FINISH);
	long out = (long)s.total_out;
	deflateEnd(&s);
	return r == Z_STREAM_END ? out : (r < 0 ? r : Z_BUF_ERROR);
}

// zs_new starts a stream, or returns NULL.
static z_stream *zs_new(int level, int windowBits, int memLevel, int strategy) {
	z_stream *s = calloc(1, sizeof(z_stream));
	if (s == NULL) return NULL;
	if (deflateInit2(s, level, Z_DEFLATED, windowBits, memLevel, strategy) != Z_OK) {
		free(s);
		return NULL;
	}
	return s;
}

static void zs_free(z_stream *s) {
	deflateEnd(s);
	free(s);
}

// zs_feed compresses n bytes of in (finishing the stream if finish), writing up to cap
// bytes to out. It returns the bytes written, or a negative zlib error; with *more set,
// output remains: call again with n 0 to take it.
static long zs_feed(z_stream *s, const unsigned char *in, unsigned long n, unsigned char *out,
		unsigned long cap, int finish, int *more) {
	s->next_in = (unsigned char *)in;
	s->avail_in = n;
	s->next_out = out;
	s->avail_out = cap;
	int r = deflate(s, finish ? Z_FINISH : Z_NO_FLUSH);
	if (r == Z_STREAM_ERROR) return r;
	*more = s->avail_out == 0 || (finish && r != Z_STREAM_END) || s->avail_in != 0;
	return (long)(cap - s->avail_out);
}

// zs_once compresses all of src into dst (cap bytes) as a stream of its own, reusing s.
static long zs_once(z_stream *s, unsigned char *dst, unsigned long cap, const unsigned char *src,
		unsigned long n) {
	if (deflateReset(s) != Z_OK) return Z_STREAM_ERROR;
	s->next_in = (unsigned char *)src;
	s->avail_in = n;
	s->next_out = dst;
	s->avail_out = cap;
	int r = deflate(s, Z_FINISH);
	return r == Z_STREAM_END ? (long)s->total_out : (r < 0 ? r : Z_BUF_ERROR);
}

static unsigned long zs_bound(z_stream *s, unsigned long n) { return deflateBound(s, n); }

// zs_each compresses inputs lying end to end in src, input i ending at ends[i], each as a
// stream of its own, end to end into dst (cap bytes), stream i ending at outs[i]. It
// returns 0, or a negative zlib error.
static int zs_each(z_stream *s, unsigned char *dst, unsigned long cap, const unsigned char *src,
		const long long *ends, long long *outs, int n) {
	unsigned long in = 0, out = 0;
	for (int i = 0; i < n; i++) {
		long r = zs_once(s, dst + out, cap - out, src + in, (unsigned long)ends[i] - in);
		if (r < 0) return (int)r;
		out += (unsigned long)r;
		in = (unsigned long)ends[i];
		outs[i] = (long long)out;
	}
	return 0;
}

// zi_new starts an inflate stream for zlib streams of any window, or returns NULL.
static z_stream *zi_new(void) {
	z_stream *s = calloc(1, sizeof(z_stream));
	if (s == NULL) return NULL;
	if (inflateInit2(s, 15) != Z_OK) {
		free(s);
		return NULL;
	}
	return s;
}

// zi_each inflates streams lying end to end in src, stream i ending at ends[i], each of at
// most maxes[i] bytes, end to end into dst (cap bytes), output i ending at outs[i], or -1 if
// stream i is not one whole zlib stream of at most maxes[i] bytes.
static long zi_once(z_stream *s, unsigned char *dst, unsigned long cap, const unsigned char *src,
		unsigned long n);
static void zi_each(z_stream *s, unsigned char *dst, const unsigned char *src,
		const long long *ends, const long long *maxes, long long *outs, int n) {
	unsigned long in = 0, out = 0;
	for (int i = 0; i < n; i++) {
		long r = maxes[i] < 0 ? -1 : zi_once(s, dst + out, (unsigned long)maxes[i] + 1, src + in, (unsigned long)ends[i] - in);
		in = (unsigned long)ends[i];
		if (r < 0 || r > maxes[i]) {
			outs[i] = -1;
			continue;
		}
		out += (unsigned long)r;
		outs[i] = (long long)out;
	}
}

// zi_prefix inflates the zlib stream src begins with into dst (cap bytes), reusing s, and
// sets *used to its length. It returns the length written; -1 if src does not begin with a
// stream, -3 if the stream runs past src, -4 if it holds more than cap bytes.
static long zi_prefix(z_stream *s, unsigned char *dst, unsigned long cap, const unsigned char *src,
		unsigned long n, unsigned long *used) {
	if (inflateReset(s) != Z_OK) return -1;
	s->next_in = (unsigned char *)src;
	s->avail_in = n;
	s->next_out = dst;
	s->avail_out = cap;
	int r = inflate(s, Z_FINISH);
	if (r == Z_STREAM_END) {
		*used = n - s->avail_in;
		return (long)s->total_out;
	}
	if (r == Z_NEED_DICT || r == Z_DATA_ERROR || r == Z_STREAM_ERROR || r == Z_MEM_ERROR) return -1;
	if (s->avail_out == 0) return -4;
	return -3;
}

static void zi_free(z_stream *s) {
	inflateEnd(s);
	free(s);
}

// zi_once inflates src, which must be one whole zlib stream, into dst (cap bytes), reusing
// s. It returns the length written, -1 if the stream is bad, does not end within src, or
// holds more than cap bytes, and -2 if bytes follow it in src.
static long zi_once(z_stream *s, unsigned char *dst, unsigned long cap, const unsigned char *src,
		unsigned long n) {
	if (inflateReset(s) != Z_OK) return -1;
	s->next_in = (unsigned char *)src;
	s->avail_in = n;
	s->next_out = dst;
	s->avail_out = cap;
	int r = inflate(s, Z_FINISH);
	if (r != Z_STREAM_END) return -1;
	if (s->avail_in != 0) return -2;
	return (long)s->total_out;
}
*/
import "C"

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"unsafe"

	_ "github.com/W-Floyd/go-reassemble/mimalloc" // what the C, C++ and Rust here allocate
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

// Encoder compresses incrementally: what Identify races.
type Encoder struct {
	s   *C.z_stream
	out []byte
}

func NewEncoder(p Params) (*Encoder, error) {
	s := C.zs_new(C.int(p.Level), C.int(p.WindowBits), C.int(p.MemLevel), C.int(p.Strategy))
	if s == nil {
		return nil, fmt.Errorf("zlib: settings %+v", p)
	}
	return &Encoder{s: s, out: make([]byte, 64<<10)}, nil
}

// Write compresses p, finishing the stream if finish, and calls emit with the output it
// gives, lent for the call; emit returning false stops it.
func (e *Encoder) Write(p []byte, finish bool, emit func([]byte) bool) error {
	off := 0 // into p: a pointer past its end is not one Go allows
	for {
		var in *C.uchar
		if off < len(p) {
			in = (*C.uchar)(unsafe.Pointer(&p[off]))
		}
		var more C.int
		k := C.zs_feed(e.s, in, C.ulong(len(p)-off), (*C.uchar)(unsafe.Pointer(&e.out[0])), C.ulong(len(e.out)), boolInt(finish), &more)
		if k < 0 {
			return fmt.Errorf("zlib: deflate: error %d", int(k))
		}
		off = len(p) - int(e.s.avail_in)
		if k > 0 && !emit(e.out[:k]) {
			return nil
		}
		if more == 0 {
			return nil
		}
	}
}

func boolInt(b bool) C.int {
	if b {
		return 1
	}
	return 0
}

func (e *Encoder) Close() { C.zs_free(e.s) }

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

// Deflater compresses whole inputs one after another in one stream's memory: Deflate's
// setup, allocating and clearing about 300 KiB twice, is most of the cost of a small input.
// Reset streams write what fresh ones do.
type Deflater struct{ s *C.z_stream }

func NewDeflater(p Params) (*Deflater, error) {
	s := C.zs_new(C.int(p.Level), C.int(p.WindowBits), C.int(p.MemLevel), C.int(p.Strategy))
	if s == nil {
		return nil, fmt.Errorf("zlib: settings %+v", p)
	}
	return &Deflater{s: s}, nil
}

// Deflate compresses src as a stream of its own, appending to dst.
func (d *Deflater) Deflate(dst, src []byte) ([]byte, error) {
	bound := int(C.zs_bound(d.s, C.ulong(len(src))))
	off := len(dst)
	dst = slices.Grow(dst, bound)[:off+bound]
	var in *C.uchar
	if len(src) > 0 {
		in = (*C.uchar)(unsafe.Pointer(&src[0]))
	}
	n := C.zs_once(d.s, (*C.uchar)(unsafe.Pointer(&dst[off])), C.ulong(bound), in, C.ulong(len(src)))
	if n < 0 {
		return dst[:off], fmt.Errorf("zlib: deflate: error %d", int(n))
	}
	return dst[:off+int(n)], nil
}

func (d *Deflater) Close() { C.zs_free(d.s) }

// Deflate compresses src with p, appending to dst.
func Deflate(dst, src []byte, p Params) ([]byte, error) {
	bound := Bound(len(src))
	off := len(dst)
	dst = slices.Grow(dst, bound)[:off+bound]
	var in *C.uchar
	if len(src) > 0 {
		in = (*C.uchar)(unsafe.Pointer(&src[0]))
	}
	n := C.zdeflate((*C.uchar)(unsafe.Pointer(&dst[off])), C.ulong(bound), in, C.ulong(len(src)),
		C.int(p.Level), C.int(p.WindowBits), C.int(p.MemLevel), C.int(p.Strategy))
	if n < 0 {
		return dst[:off], fmt.Errorf("zlib: deflate %+v: error %d", p, int(n))
	}
	return dst[:off+int(n)], nil
}

// Bound is the most deflateBound returns for n bytes at any settings (a gzip wrapper with
// no header fields included), without the stream it asks: setting one up cost as much as
// compressing a 4 KiB page.
func Bound(n int) int {
	fixed := n + n>>3 + n>>8 + n>>9 + 4
	stored := n + n>>5 + n>>7 + n>>11 + 7
	return max(fixed, stored) + 18
}

// Inflater decompresses whole zlib streams one after another in one stream's memory.
type Inflater struct{ s *C.z_stream }

func NewInflater() (*Inflater, error) {
	s := C.zi_new()
	if s == nil {
		return nil, fmt.Errorf("zlib: inflate setup")
	}
	return &Inflater{s: s}, nil
}

// Inflate decompresses src, which must be exactly one zlib stream of at most max bytes,
// into dst's spare room (growing it), returning dst with the plain text appended and
// whether src was such a stream.
func (f *Inflater) Inflate(dst, src []byte, max int) ([]byte, bool) {
	if max < 0 {
		return dst, false
	}
	off := len(dst)
	dst = slices.Grow(dst, max+1)[:off+max+1] // one past max: a longer stream fails, not truncates
	var in *C.uchar
	if len(src) > 0 {
		in = (*C.uchar)(unsafe.Pointer(&src[0]))
	}
	n := C.zi_once(f.s, (*C.uchar)(unsafe.Pointer(&dst[off])), C.ulong(max+1), in, C.ulong(len(src)))
	if n < 0 || int(n) > max {
		return dst[:off], false
	}
	return dst[:off+int(n)], true
}

func (f *Inflater) Close() { C.zi_free(f.s) }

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
	if max < 0 {
		return dst, 0, ErrNotStream
	}
	if len(src) == 0 {
		return dst, 0, ErrShort
	}
	off := len(dst)
	// Output room doubles from a guess: reinflating costs less than holding max for each.
	for room := min(max+1, 4*len(src)+4096); ; room = min(2*room, max+1) {
		dst = slices.Grow(dst[:off], room)[:off+room]
		var used C.ulong
		n := C.zi_prefix(f.s, (*C.uchar)(unsafe.Pointer(&dst[off])), C.ulong(room), (*C.uchar)(unsafe.Pointer(&src[0])), C.ulong(len(src)), &used)
		switch {
		case n >= 0 && int(n) <= max:
			return dst[:off+int(n)], int(used), nil
		case n == -3:
			return dst[:off], 0, ErrShort
		case n == -4 && room <= max:
			continue
		}
		return dst[:off], 0, ErrNotStream
	}
}

// DeflateEach compresses inputs lying end to end in src, input i ending at ends[i], each as
// a stream of its own, appending them end to end to dst; it returns dst and where each
// stream ends in it. One call for many inputs: a cgo call each, for inputs of a few KiB,
// cost the Go scheduler more CPU than compressing them.
func (d *Deflater) DeflateEach(dst, src []byte, ends []int64) ([]byte, []int64, error) {
	if len(ends) == 0 {
		return dst, nil, nil
	}
	bound, in := 0, int64(0)
	for _, e := range ends {
		bound += int(C.zs_bound(d.s, C.ulong(e-in)))
		in = e
	}
	off := len(dst)
	dst = slices.Grow(dst, bound+1)[:off+bound+1] // +1: an address for empty output
	outs := make([]int64, len(ends))
	var sp *C.uchar
	if len(src) > 0 {
		sp = (*C.uchar)(unsafe.Pointer(&src[0]))
	}
	r := C.zs_each(d.s, (*C.uchar)(unsafe.Pointer(&dst[off])), C.ulong(bound), sp,
		(*C.longlong)(unsafe.Pointer(&ends[0])), (*C.longlong)(unsafe.Pointer(&outs[0])), C.int(len(ends)))
	if r < 0 {
		return dst[:off], nil, fmt.Errorf("zlib: deflate: error %d", int(r))
	}
	for i := range outs {
		outs[i] += int64(off)
	}
	return dst[:off+int(outs[len(outs)-1]-int64(off))], outs, nil
}

// InflateEach inflates streams lying end to end in src, stream i ending at ends[i], each
// of at most maxes[i] bytes, appending their output end to end to dst; it returns dst and
// where each output ends in it, -1 for a stream that is not one whole zlib stream of at
// most its max (which adds nothing to dst); a negative max fails its stream.
func (f *Inflater) InflateEach(dst, src []byte, ends, maxes []int64) ([]byte, []int64) {
	if len(ends) == 0 {
		return dst, nil
	}
	total := int64(0)
	for _, m := range maxes {
		total += max(m, 0)
	}
	off := len(dst)
	dst = slices.Grow(dst, int(total)+1)[:off+int(total)+1] // room for the last stream's one past max
	outs := make([]int64, len(ends))
	var sp *C.uchar
	if len(src) > 0 {
		sp = (*C.uchar)(unsafe.Pointer(&src[0]))
	}
	C.zi_each(f.s, (*C.uchar)(unsafe.Pointer(&dst[off])), sp, (*C.longlong)(unsafe.Pointer(&ends[0])),
		(*C.longlong)(unsafe.Pointer(&maxes[0])), (*C.longlong)(unsafe.Pointer(&outs[0])), C.int(len(ends)))
	end := int64(0)
	for i := range outs {
		if outs[i] >= 0 {
			end = outs[i]
			outs[i] += int64(off)
		}
	}
	return dst[:off+int(end)], outs
}
