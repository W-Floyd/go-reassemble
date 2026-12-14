// Package rapidgzip is rapidgzip's parallel deflate decoder, compiled in through cgo: it
// decodes one deflate stream on many cores, finding block boundaries speculatively, which
// compress/flate decodes on one. Its confirmed boundaries (Checkpoints) are where chunks of
// the stream can be analyzed apart.
//
// src/ is github.com/mxmlnkn/indexed_bzip2 at rapidgzip-v0.16.2
// (59eb3317063f14a9b1b5cbc50989bba99992b7b7): src/core, src/rapidgzip, src/filereader,
// src/huffman and src/indexed_bzip2 (format detection includes it), less their CMake files,
// dual MIT and Apache-2.0 (LICENSE-MIT, LICENSE-APACHE). Built without ISA-L, whose assembly
// cgo cannot build, and without rpmalloc; zlib is internal/zlib's. rgz.cpp is the C face. Go's
// build cache does not hash the included headers: vendorsum.go does (TestVendorSum).
package rapidgzip

/*
#cgo CXXFLAGS: -O3 -DNDEBUG -std=c++17 -I${SRCDIR}/src -I${SRCDIR}/../zlib
#cgo linux LDFLAGS: -lpthread
#include <stdlib.h>
#include "rgz.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"io"
	"runtime/cgo"
	"unsafe"

	_ "github.com/W-Floyd/go-reassemble/internal/zlib" // its symbols
)

// linkedVendor puts the vendored headers' hash in this package's object code.
var linkedVendor = vendorSum

// Reader decodes a raw deflate stream in parallel, giving its plain text in order.
type Reader struct {
	r   *C.rgz
	h   cgo.Handle
	src *source
}

type source struct {
	r   io.ReaderAt
	err error
}

// Checkpoint is a deflate block boundary: Bit bits into the stream, at Plain bytes of its
// plain text.
type Checkpoint struct{ Bit, Plain uint64 }

// Open starts decoding r's size-byte deflate stream on threads threads (0: one per core),
// chunk compressed bytes per unit of work (0: rapidgzip's 4 MiB).
func Open(r io.ReaderAt, size int64, threads int, chunk int64) (*Reader, error) {
	if chunk <= 0 {
		chunk = 4 << 20
	}
	src := &source{r: r}
	h := cgo.NewHandle(src)
	var errb [256]C.char
	rr := C.rgz_open(C.uintptr_t(h), C.uint64_t(size), C.size_t(threads), C.uint64_t(chunk), &errb[0], C.size_t(len(errb)))
	if rr == nil {
		h.Delete()
		return nil, readErr(src, "rapidgzip: "+C.GoString(&errb[0]))
	}
	return &Reader{r: rr, h: h, src: src}, nil
}

func readErr(src *source, msg string) error {
	if src.err != nil {
		return fmt.Errorf("%s: %w", msg, src.err)
	}
	return errors.New(msg)
}

func (r *Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var errb [256]C.char
	n := C.rgz_read(r.r, unsafe.Pointer(&p[0]), C.size_t(len(p)), &errb[0], C.size_t(len(errb)))
	switch {
	case n < 0:
		return 0, readErr(r.src, "rapidgzip: "+C.GoString(&errb[0]))
	case n == 0:
		return 0, io.EOF
	}
	return int(n), nil
}

// Checkpoints appends to dst the block boundaries confirmed so far, ascending.
func (r *Reader) Checkpoints(dst []Checkpoint) []Checkpoint {
	n := int(C.rgz_checkpoints(r.r, nil, nil, 0))
	if n == 0 {
		return dst
	}
	bits := make([]C.uint64_t, n)
	plain := make([]C.uint64_t, n)
	n = min(n, int(C.rgz_checkpoints(r.r, &bits[0], &plain[0], C.size_t(n))))
	for i := range n {
		dst = append(dst, Checkpoint{uint64(bits[i]), uint64(plain[i])})
	}
	return dst
}

// Close stops decoding and frees the reader.
func (r *Reader) Close() error {
	C.rgz_close(r.r)
	r.h.Delete()
	return nil
}

//export rgzGoRead
func rgzGoRead(h C.uintptr_t, pos C.uint64_t, p unsafe.Pointer, n C.size_t) C.int {
	src := cgo.Handle(h).Value().(*source)
	buf := unsafe.Slice((*byte)(p), int(n))
	if k, err := src.r.ReadAt(buf, int64(pos)); k < len(buf) {
		if err == nil || err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		src.err = err
		return -1
	}
	return 0
}
