// Package zlib is the reference zlib's deflate, compiled in through cgo, to recreate
// streams zlib made byte for byte: Go's compress/flate and klauspost's encode the same
// plain text differently. A stream it reproduces needs no preflate corrections, which cost
// a stream 24-38 bytes even when nothing needs correcting: a map database's 1.5 million
// row blobs, all zlib -6, would pay about 45 MB in them.
//
// The sources are zlib 1.3.1's deflate side (zlib-1.3.1.tar.gz, SHA-256 9a93b2b7dfdac77c
// eba5a558a580e74667dd6fede4585b91eefb60f03b72df23), with LICENSE: pinned, like preflate,
// because a recipe that names its parameters is only as good as the encoder that rebuilds
// it. Inflating needs no pinning: any correct decoder agrees.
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

static unsigned long zbound(unsigned long n, int windowBits, int memLevel) {
	z_stream s = {0};
	if (deflateInit2(&s, 9, Z_DEFLATED, windowBits, memLevel, Z_DEFAULT_STRATEGY) != Z_OK)
		return n + n / 8 + 64;
	unsigned long b = deflateBound(&s, n);
	deflateEnd(&s);
	return b;
}
*/
import "C"

import (
	"bytes"
	"fmt"
	"unsafe"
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
	var in *C.uchar
	if len(p) > 0 {
		in = (*C.uchar)(unsafe.Pointer(&p[0]))
	}
	n := C.ulong(len(p))
	for {
		var more C.int
		k := C.zs_feed(e.s, in, n, (*C.uchar)(unsafe.Pointer(&e.out[0])), C.ulong(len(e.out)), boolInt(finish), &more)
		if k < 0 {
			return fmt.Errorf("zlib: deflate: error %d", int(k))
		}
		left := C.ulong(e.s.avail_in)
		if consumed := n - left; consumed > 0 {
			in = (*C.uchar)(unsafe.Add(unsafe.Pointer(in), consumed))
		}
		n = left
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

// Candidates are the settings worth racing for a stream of window bits (negative: raw):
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

// chunk is how much plain text each candidate takes at a time: a wrong one usually
// diverges within zlib's first block, about 16 K symbols at memLevel 8.
const chunk = 64 << 10

// Identify returns the first of cands that compresses plain to exactly stream, racing them
// a chunk of plain text at a time and dropping each at its first wrong byte, so a wrong one
// costs only what it compressed before that. A match is a byte-for-byte proof.
func Identify(stream, plain []byte, cands []Params) (Params, bool, error) {
	type racer struct {
		p   Params
		e   *Encoder
		pos int // bytes of stream matched
		out bool
	}
	var rs []*racer
	defer func() {
		for _, r := range rs {
			r.e.Close()
		}
	}()
	for _, p := range cands {
		e, err := NewEncoder(p)
		if err != nil {
			continue // settings this zlib rejects match nothing
		}
		rs = append(rs, &racer{p: p, e: e})
	}
	for off := 0; ; off += chunk {
		end := min(off+chunk, len(plain))
		finish := end == len(plain)
		alive := rs[:0]
		for _, r := range rs {
			ok := true
			err := r.e.Write(plain[off:end], finish, func(b []byte) bool {
				if r.pos+len(b) > len(stream) || !bytes.Equal(b, stream[r.pos:r.pos+len(b)]) {
					ok = false
					return false
				}
				r.pos += len(b)
				return true
			})
			if err != nil {
				return Params{}, false, err
			}
			if ok {
				alive = append(alive, r)
			} else {
				r.e.Close()
			}
		}
		rs = alive
		if finish || len(rs) == 0 {
			break
		}
	}
	for i, r := range rs {
		if r.pos == len(stream) {
			rs = append(rs[:i], rs[i+1:]...)
			r.e.Close()
			return r.p, true, nil
		}
	}
	return Params{}, false, nil
}

// Deflate compresses src with p, appending to dst.
func Deflate(dst, src []byte, p Params) ([]byte, error) {
	bound := int(C.zbound(C.ulong(len(src)), C.int(p.WindowBits), C.int(p.MemLevel)))
	off := len(dst)
	dst = append(dst, make([]byte, bound)...)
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
