//go:build linux

package mimalloc

/*
#cgo CFLAGS: -O2 -DNDEBUG -DMI_MALLOC_OVERRIDE -I${SRCDIR}/src -I${SRCDIR}/include
*/
import "C"
