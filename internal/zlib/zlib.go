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
