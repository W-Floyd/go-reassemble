// Package libzstd is the reference zstd library, compiled in through cgo, for what
// klauspost's encoder does poorly: deltas against a large base. Its long-distance matcher
// finds matches across hundreds of MiB that klauspost's best level misses (a 128 MiB file
// with one edit: 14 KB against 22 MB), in a tenth of the time.
//
// zstd.c is zstd v1.5.7's single-file library (build/single_file_libs/
// create_single_file_library.sh, from zstd-1.5.7.tar.gz, SHA-256 eb33e51f49a15e02
// 3950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3), with zstd.h, zstd_errors.h and LICENSE:
// cgo compiles it with the build's C compiler, zig cc for the static Linux builds.
package libzstd

/*
#cgo CFLAGS: -O3
#cgo linux LDFLAGS: -lpthread
#include <stdlib.h>
#include "zstd.h"

// delta encodes src with prefix as its raw-content dictionary, as zstd --patch-from --long
// does. It returns the encoded size, or a zstd error code (ZSTD_isError).
static size_t delta(void *dst, size_t cap, const void *src, size_t n, const void *prefix,
		size_t pn, int level, int windowLog, int workers) {
	ZSTD_CCtx *c = ZSTD_createCCtx();
	if (c == NULL) return (size_t)-ZSTD_error_memory_allocation;
	size_t r = ZSTD_CCtx_setParameter(c, ZSTD_c_compressionLevel, level);
	if (!ZSTD_isError(r)) r = ZSTD_CCtx_setParameter(c, ZSTD_c_windowLog, windowLog);
	if (!ZSTD_isError(r)) r = ZSTD_CCtx_setParameter(c, ZSTD_c_enableLongDistanceMatching, 1);
	if (!ZSTD_isError(r) && workers > 0) r = ZSTD_CCtx_setParameter(c, ZSTD_c_nbWorkers, workers);
	if (!ZSTD_isError(r) && pn > 0) r = ZSTD_CCtx_refPrefix(c, prefix, pn);
	if (!ZSTD_isError(r)) r = ZSTD_compress2(c, dst, cap, src, n);
	ZSTD_freeCCtx(c);
	return r;
}
*/
import "C"

import (
	"errors"
	"math/bits"
	"unsafe"

	_ "github.com/W-Floyd/go-reassemble/mimalloc" // what the C, C++ and Rust here allocate
)

// MaxWindowLog is the largest window zstd allows on 64-bit hosts: 2 GiB.
const MaxWindowLog = 31

// WindowLog is the window a delta of target against base needs: both, as one stream.
func WindowLog(base, target int) int {
	return min(max(bits.Len(uint(max(base+target, 1)-1)), 10), MaxWindowLog)
}

// Delta encodes target as a zstd frame with base as its raw-content dictionary, decoded by
// any zstd decoder given the same base (zstd -d --patch-from, or klauspost's
// WithDecoderDictRaw). workers above 0 spreads the encode over threads.
func Delta(base, target []byte, level, workers int) ([]byte, int, error) {
	if len(base)+len(target) > 1<<MaxWindowLog {
		return nil, 0, errors.New("libzstd: base and target exceed the largest window")
	}
	wl := WindowLog(len(base), len(target))
	dst := make([]byte, C.ZSTD_compressBound(C.size_t(len(target))))
	n := C.delta(ptr(dst), C.size_t(len(dst)), ptr(target), C.size_t(len(target)), ptr(base), C.size_t(len(base)),
		C.int(level), C.int(wl), C.int(workers))
	if C.ZSTD_isError(n) != 0 {
		return nil, 0, errors.New("libzstd: " + C.GoString(C.ZSTD_getErrorName(n)))
	}
	return dst[:n], wl, nil
}

// ptr is b's data for C, or nil when it is empty.
func ptr(b []byte) unsafe.Pointer {
	if len(b) == 0 {
		return nil
	}
	return unsafe.Pointer(&b[0])
}
