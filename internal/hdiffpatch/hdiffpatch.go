package hdiffpatch

/*
#cgo CFLAGS: -O3 -DNDEBUG -I${SRCDIR}/../libzstd -D_CompressPlugin_zstd -D_IS_USED_MULTITHREAD=1 -D_HPATCH_IS_USED_MULTITHREAD=0 -DIS_NOTICE_compress_canceled=0
#cgo CXXFLAGS: -O3 -DNDEBUG -std=c++11 -Wno-nontrivial-memcall -I${SRCDIR}/../libzstd -D_CompressPlugin_zstd -D_IS_USED_MULTITHREAD=1 -D_HPATCH_IS_USED_MULTITHREAD=0 -DIS_NOTICE_compress_canceled=0
#cgo linux LDFLAGS: -lpthread
#cgo darwin,arm64 LDFLAGS: ${SRCDIR}/omp/target/darwin_arm64/libsais.a ${SRCDIR}/omp/target/darwin_arm64/libomp.a
#cgo darwin,amd64 LDFLAGS: ${SRCDIR}/omp/target/darwin_amd64/libsais.a ${SRCDIR}/omp/target/darwin_amd64/libomp.a
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/omp/target/linux_arm64/libsais.a ${SRCDIR}/omp/target/linux_arm64/libomp.a
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/omp/target/linux_amd64/libsais.a ${SRCDIR}/omp/target/linux_amd64/libomp.a
#include <stdlib.h>
#include "hdp.h"
*/
import "C"

//go:generate ./omp/build.sh

import (
	"errors"
	"fmt"
	"io"
	"runtime/cgo"
	"sync"
	"sync/atomic"
	"unsafe"

	// The zstd symbols hdp.cpp's plugins call are compiled there.
	_ "github.com/W-Floyd/go-reassemble/internal/libzstd"
	_ "github.com/W-Floyd/go-reassemble/mimalloc" // what the C, C++ and Rust here allocate
)

// linkedOmp puts libomp's and libsais's hash in this package's object code: Go's build cache
// keys a link on its packages' contents, not on the archives LDFLAGS names, and an unused
// const compiles to nothing.
var linkedOmp = ompSum

func init() { C.hdp_omp_init() }

const (
	// Level is the zstd level patches are compressed at: what the measurements behind this op
	// used (hdiffz -m -c-zstd-9), within a few percent of 19 at a fraction of the time.
	Level = 9
	// DictBits is the zstd window patches are compressed with, as hdiffz's default (8 MiB).
	// A patch carries it in its frame header; a decoder holds that much.
	DictBits = 23
	// MatchScore is hdiffz -m's default, which suits binaries.
	MatchScore = 4
	// FastBlock is hdiffz -m's block match (-block-1k), run before the byte-by-byte match: it
	// takes long identical runs out first, which makes similar inputs faster and smaller.
	FastBlock = 1 << 10
	// StreamBlock is hdiffz -s's default match block.
	StreamBlock = 64
	// ScreenLevel is the zstd level of a screen, which is only measured.
	ScreenLevel = 3
	// StepMem is the patch step every patch is made with (hdiffz's default): what patching
	// holds of covers and new bytes at once.
	StepMem = 256 << 10
	// MaxStep is the largest step Patch accepts, so a corrupt header cannot ask for gigabytes.
	MaxStep = 64 << 20
	// ioCache is what Patch gives HDiffPatch for reading old bytes and the patch.
	ioCache = 1 << 20
)

// Live is how many bytes this package holds in C memory right now, Buffers included: the
// Go runtime does not see them.
func Live() int64 { return live.Load() }

var live atomic.Int64

// Buffer is memory outside the Go heap that Diff takes without copying, and scrambles.
// Free it: the garbage collector does not.
type Buffer struct {
	p unsafe.Pointer
	n int
}

// SetHugePages sets whether Linux is asked to back Buffers with huge pages, compacting
// memory for them if it must (on by default): the diff's search reads them at random. On the
// fragmented trial server, a 2 GB target's buffer got 15% huge pages with it.
func SetHugePages(on bool) {
	C.hdp_huge = 0
	if on {
		C.hdp_huge = 1
	}
}

// buffers are the live Buffers by address, so that Diff knows a slice of one.
var buffers sync.Map // unsafe.Pointer -> *Buffer

// NewBuffer allocates n bytes in C memory.
func NewBuffer(n int) *Buffer {
	b := &Buffer{n: n}
	if n > 0 {
		b.p = C.malloc(C.size_t(n))
		if b.p == nil {
			panic(fmt.Sprintf("hdiffpatch: cannot allocate %d bytes", n))
		}
		C.hdp_hugepages(b.p, C.size_t(n))
		live.Add(int64(n))
		buffers.Store(b.p, b)
	}
	return b
}

// bufferOf is the Buffer b is the whole of, if any.
func bufferOf(b []byte) *Buffer {
	if len(b) == 0 {
		return nil
	}
	v, ok := buffers.Load(unsafe.Pointer(&b[0]))
	if !ok || v.(*Buffer).n != len(b) {
		return nil
	}
	return v.(*Buffer)
}

// Bytes is the buffer's memory; it must not be used after Free.
func (b *Buffer) Bytes() []byte {
	if b.n == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(b.p), b.n)
}

func (b *Buffer) Free() {
	if b.p != nil {
		buffers.Delete(b.p)
		C.free(b.p)
		live.Add(-int64(b.n))
		b.p, b.n = nil, 0
	}
}

func cbytes(b *Buffer) (*C.uchar, C.size_t) {
	if b == nil || b.n == 0 {
		return nil, 0
	}
	return (*C.uchar)(b.p), C.size_t(b.n)
}

// Diff makes a patch turning old into new: HDiffPatch's in-memory diff (hdiffz -m), as a
// single compressed diff (HDIFFSF20) compressed with zstd at Level, byte for byte what
// hdiffz -m -SD -c-zstd-9-23 -p-1 writes. HDiffPatch rearranges its inputs in place, so
// an input that is the whole of a Buffer is taken as it is and left scrambled; any other is
// copied into C memory first. threads above 1 spreads the match search.
func Diff(old, new []byte, threads int) ([]byte, error) {
	in := func(b []byte) (*Buffer, func()) {
		if c := bufferOf(b); c != nil {
			return c, func() {}
		}
		c := NewBuffer(len(b))
		copy(c.Bytes(), b)
		return c, c.Free
	}
	o, freeO := in(old)
	defer freeO()
	n, freeN := in(new)
	defer freeN()
	return DiffBuffers(o, n, threads)
}

// DiffBuffers is Diff of buffers already in C memory, which it leaves scrambled.
func DiffBuffers(old, new *Buffer, threads int) ([]byte, error) {
	var out C.hdp_patch
	var errb [256]C.char
	op, on := cbytes(old)
	np, nn := cbytes(new)
	// HDiffPatch's own allocations are counted at their peak, while it runs.
	peak := DiffMemoryThreads(int64(on), int64(nn), threads) - int64(on) - int64(nn)
	live.Add(peak)
	defer live.Add(-peak)
	if C.hdp_diff_mem(np, nn, op, on, Level, DictBits, MatchScore, FastBlock, C.int(max(threads, 1)), &out, &errb[0], C.size_t(len(errb))) != 0 {
		return nil, errors.New("hdiffpatch: " + C.GoString(&errb[0]))
	}
	defer C.hdp_patch_free(&out)
	return C.GoBytes(unsafe.Pointer(out.data), C.int(out.size)), nil
}

// DiffStream makes a patch turning old into new with HDiffPatch's stream diff (hdiffz -s),
// at a zstd level: it reads both through their ReaderAt, holding about StreamMemory, and
// makes patches about twice -m's. With keep false it only measures the patch.
func DiffStream(old io.ReaderAt, oldSize int64, new io.ReaderAt, newSize int64, level int, keep bool) ([]byte, int64, error) {
	oh, nh := newReader(old), newReader(new)
	defer oh.Delete()
	defer nh.Delete()
	var out C.hdp_patch
	pout := &out
	if !keep {
		pout = nil
	}
	var size C.uint64_t
	var errb [256]C.char
	peak := StreamMemory(oldSize, newSize)
	live.Add(peak)
	defer live.Add(-peak)
	if C.hdp_diff_stream(C.uintptr_t(nh), C.uint64_t(newSize), C.uintptr_t(oh), C.uint64_t(oldSize), C.int(level), DictBits, StreamBlock, pout, &size, &errb[0], C.size_t(len(errb))) != 0 {
		return nil, 0, readerErr("hdiffpatch: "+C.GoString(&errb[0]), oh, nh)
	}
	if !keep {
		return nil, int64(size), nil
	}
	defer C.hdp_patch_free(&out)
	return C.GoBytes(unsafe.Pointer(out.data), C.int(out.size)), int64(size), nil
}

// Screen estimates the size of new's patch against old cheaply: a stream diff at
// ScreenLevel, measured and dropped.
func Screen(old io.ReaderAt, oldSize int64, new io.ReaderAt, newSize int64) (int64, error) {
	_, n, err := DiffStream(old, oldSize, new, newSize, ScreenLevel, false)
	return n, err
}

// AloneSize is n bytes read from r compressed on their own by zstd at Level and DictBits:
// what a patch of them against nothing costs, less a header, and the size a patch has to
// beat. It holds only the encoder.
func AloneSize(r io.Reader, n int64, threads int) (int64, error) {
	threads = min(threads, ZstdThreads)
	mem := zstdMemory(threads)
	live.Add(mem)
	defer live.Add(-mem)
	ctx := C.hdp_zstd_new(Level, C.int(windowLog(n)), C.uint64_t(n), C.int(threads))
	if ctx == nil {
		return 0, errors.New("hdiffpatch: zstd encoder")
	}
	defer C.hdp_zstd_free(ctx)
	buf := (*[1 << 20]byte)(C.malloc(1 << 20))
	defer C.free(unsafe.Pointer(buf))
	var size C.uint64_t
	for left := n; ; {
		k, err := io.ReadFull(r, buf[:min(left, int64(len(buf)))])
		left -= int64(k)
		if err != nil && left > 0 {
			return 0, err
		}
		end := C.int(0)
		if left == 0 {
			end = 1
		}
		if C.hdp_zstd_feed(ctx, (*C.uchar)(unsafe.Pointer(buf)), C.size_t(k), end, &size) != 0 {
			return 0, errors.New("hdiffpatch: zstd failed")
		}
		if left == 0 {
			return int64(size), nil
		}
	}
}

// windowLog is DictBits, made smaller for small inputs as HDiffPatch's zstd plugin does.
func windowLog(n int64) int {
	wl := DictBits
	for wl > 10 && 1<<(wl-1) >= n {
		wl--
	}
	return wl
}

// Info is what a patch's header says.
type Info struct {
	NewSize, OldSize                 int64
	UncompressedSize, CompressedSize int64
	Covers, StepMem                  int64
	CompressType                     string
}

// Patch writes new, newSize bytes, from old and a patch Diff or DiffStream made, reading the
// patch once in order and old at random; it holds about PatchMemory.
func Patch(old io.ReaderAt, oldSize int64, patch io.Reader, patchSize int64, newSize int64, w io.Writer) (Info, error) {
	oh := newReader(old)
	defer oh.Delete()
	ph := cgo.NewHandle(&seqReader{r: patch})
	defer ph.Delete()
	wh := cgo.NewHandle(&seqWriter{w: w})
	defer wh.Delete()
	var info C.hdp_info
	var errb [256]C.char
	peak := PatchMemory()
	live.Add(peak)
	defer live.Add(-peak)
	rc := C.hdp_patch_stream(C.uintptr_t(oh), C.uint64_t(oldSize), C.uintptr_t(ph), C.uint64_t(patchSize),
		C.uintptr_t(wh), C.uint64_t(newSize), ioCache, MaxStep, &info, &errb[0], C.size_t(len(errb)))
	inf := Info{
		NewSize: int64(info.new_size), OldSize: int64(info.old_size),
		UncompressedSize: int64(info.uncompressed_size), CompressedSize: int64(info.compressed_size),
		Covers: int64(info.cover_count), StepMem: int64(info.step_mem),
		CompressType: C.GoString(&info.compress_type[0]),
	}
	if rc != 0 {
		msg := "hdiffpatch: " + C.GoString(&errb[0])
		for _, h := range []cgo.Handle{oh, ph, wh} {
			if e := h.Value().(errHolder).failure(); e != nil {
				return inf, fmt.Errorf("%s: %w", msg, e)
			}
		}
		return inf, errors.New(msg)
	}
	if n := wh.Value().(*seqWriter).pos; n != newSize {
		return inf, fmt.Errorf("hdiffpatch: patched %d bytes, want %d", n, newSize)
	}
	return inf, nil
}

// DiffMemory is about the most Diff holds at once for these sizes: both inputs, and
// HDiffPatch's suffix array and match structures, 5 bytes a byte of old (9 from 2 GiB; hdiffz
// documents new + 5×old counting old once), or later the patch twice as it is handed over,
// and zstd's encoder. Fitted to peak RSS (spike/hdiffmem): 5.07×old beyond the inputs for
// similar inputs of 16 to 256 MiB, 3.6×old for unrelated ones, under 0.1×old for inputs a
// block match takes whole. From 64 MiB of old, the suffix array's 3-byte prefix table adds
// 64 MiB (128 from 2 GiB).
func DiffMemory(old, new int64) int64 { return DiffMemoryThreads(old, new, ZstdThreads) }

// DiffMemoryThreads is DiffMemory for a Diff on threads threads: its zstd runs as many
// workers, up to ZstdThreads.
func DiffMemoryThreads(old, new int64, threads int) int64 {
	k, table := int64(5), int64(0)
	if old >= 64<<20 {
		table = 64 << 20
	}
	if old >= 2<<30 {
		k, table = 9, 128<<20
	}
	return old + new + max(k*old+new/8+table, 2*new) + zstdMemory(min(max(threads, 1), ZstdThreads))
}

// MaxThreads is the most threads a Diff searches with, and ZstdThreads the most its zstd
// and AloneSize's compress with: past 8, zstd's jobs outnumber a patch's.
const MaxThreads, ZstdThreads = 32, 8

// zstdEncoder is about what zstd holds compressing at Level with an 8 MiB window, and
// zstdWorker what each worker past the first adds: 8 took 70 MB more than 1.
const zstdEncoder, zstdWorker = 48 << 20, 16 << 20

func zstdMemory(threads int) int64 { return zstdEncoder + int64(max(threads-1, 0))*zstdWorker }

// StreamMemory is about what DiffStream holds: hdiffz documents oldSize×16/matchBlock +
// matchBlock×5, but the uncompressed patch is held whole before zstd takes it, as large as
// new when nothing matches (spike/hdiffmem: 327 MB for unrelated 256 MiB inputs).
func StreamMemory(old, new int64) int64 {
	return old*16/StreamBlock + StreamBlock*5 + new + zstdEncoder
}

// PatchMemory is about what Patch holds: its step and I/O cache, and zstd's decoder with
// the patch's window.
func PatchMemory() int64 { return StepMem + ioCache + 1<<DictBits + 1<<20 }

type errHolder interface{ failure() error }

type readerAt struct {
	r   io.ReaderAt
	err error
}

func (r *readerAt) failure() error { return r.err }

func newReader(r io.ReaderAt) cgo.Handle { return cgo.NewHandle(&readerAt{r: r}) }

func readerErr(msg string, hs ...cgo.Handle) error {
	for _, h := range hs {
		if e := h.Value().(errHolder).failure(); e != nil {
			return fmt.Errorf("%s: %w", msg, e)
		}
	}
	return errors.New(msg)
}

// seqReader reads the patch, which HDiffPatch reads once in order.
type seqReader struct {
	r   io.Reader
	pos int64
	err error
}

func (r *seqReader) failure() error { return r.err }

type seqWriter struct {
	w   io.Writer
	pos int64
	err error
}

func (w *seqWriter) failure() error { return w.err }

//export hdpGoRead
func hdpGoRead(h C.uintptr_t, pos C.uint64_t, p *C.uchar, n C.size_t) C.int {
	buf := unsafe.Slice((*byte)(unsafe.Pointer(p)), int(n))
	switch r := cgo.Handle(h).Value().(type) {
	case *readerAt:
		if k, err := r.r.ReadAt(buf, int64(pos)); k < len(buf) {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			r.err = err
			return -1
		}
	case *seqReader:
		if int64(pos) != r.pos {
			r.err = fmt.Errorf("patch read at %d, after %d", pos, r.pos)
			return -1
		}
		if _, err := io.ReadFull(r.r, buf); err != nil {
			r.err = err
			return -1
		}
		r.pos += int64(n)
	default:
		return -1
	}
	return 0
}

//export hdpGoWrite
func hdpGoWrite(h C.uintptr_t, pos C.uint64_t, p *C.uchar, n C.size_t) C.int {
	w := cgo.Handle(h).Value().(*seqWriter)
	if int64(pos) != w.pos {
		w.err = fmt.Errorf("patch wrote at %d, after %d", pos, w.pos)
		return -1
	}
	if _, err := w.w.Write(unsafe.Slice((*byte)(unsafe.Pointer(p)), int(n))); err != nil {
		w.err = err
		return -1
	}
	w.pos += int64(n)
	return 0
}
