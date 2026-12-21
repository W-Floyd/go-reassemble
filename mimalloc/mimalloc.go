//go:build linux

package mimalloc

/*
#cgo CFLAGS: -O2 -DNDEBUG -DMI_MALLOC_OVERRIDE -I${SRCDIR}/src -I${SRCDIR}/include
#include "mimalloc.h"

#include <stdlib.h>
#include <string.h>

// For tests: a block of n bytes, written so its pages are resident.
static void* reassemble_mi_touched(size_t n) {
	void* p = malloc(n);
	if (p != NULL) memset(p, 1, n);
	return p;
}
*/
import "C"

import (
	"time"
	"unsafe"
)

// PurgeEvery is how often freed memory is handed back to the OS. mimalloc purges only from
// inside an allocator call, after a delay (4 s for its arenas): a cgo thread that goes idle
// once its stream is done never makes one, and what it freed stays committed.
const PurgeEvery = time.Second

func init() {
	go func() {
		for range time.Tick(PurgeEvery) {
			Purge()
		}
	}()
}

// Purge hands every free range of mimalloc's arenas back to the OS now, from any thread.
func Purge() { C.mi_arenas_purge() }

// touched and free are C's malloc, its pages written, and free: for tests, which cannot use
// cgo themselves.
func touched(n int) unsafe.Pointer { return C.reassemble_mi_touched(C.size_t(n)) }
func free(p unsafe.Pointer)        { C.free(p) }
