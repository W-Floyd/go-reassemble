package preflate

/*
#cgo darwin,arm64 LDFLAGS: ${SRCDIR}/ffi/target/darwin_arm64/libpreflate_ffi.a
#cgo darwin,amd64 LDFLAGS: ${SRCDIR}/ffi/target/darwin_amd64/libpreflate_ffi.a
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/ffi/target/linux_arm64/libpreflate_ffi.a
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/ffi/target/linux_amd64/libpreflate_ffi.a
#cgo linux LDFLAGS: -ldl -lpthread -lm
#include "ffi/preflate_ffi.h"
*/
import "C"

import (
	"errors"
	"unsafe"
)

//go:generate ./build.sh

// PlainLimit caps how far a stream may inflate, against deflate bombs.
const PlainLimit = 1 << 30

func ptr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

// take copies a buffer Rust allocated into Go memory and frees it.
func take(b C.pf_buf) []byte {
	defer C.pf_free(b)
	return C.GoBytes(unsafe.Pointer(b.ptr), C.int(b.len))
}

// Analyze inflates the raw deflate stream at the start of data, and returns its plain
// content, the corrections that turn that content back into the stream, and how many bytes
// of data the stream was.
func Analyze(data []byte) (plain, corrections []byte, n int, err error) {
	var p, c, e C.pf_buf
	var consumed C.size_t
	if C.pf_analyze(ptr(data), C.size_t(len(data)), PlainLimit, &p, &c, &consumed, &e) != 0 {
		return nil, nil, 0, errors.New("preflate: " + string(take(e)))
	}
	return take(p), take(c), int(consumed), nil
}

// Recreate rebuilds the deflate stream Analyze was given.
func Recreate(plain, corrections []byte) ([]byte, error) {
	var out, e C.pf_buf
	if C.pf_recreate(ptr(plain), C.size_t(len(plain)), ptr(corrections), C.size_t(len(corrections)), PlainLimit, &out, &e) != 0 {
		return nil, errors.New("preflate: " + string(take(e)))
	}
	return take(out), nil
}
