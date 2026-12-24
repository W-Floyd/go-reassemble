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
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"unsafe"

	_ "github.com/W-Floyd/go-reassemble/mimalloc" // what the C, C++ and Rust here allocate
)

//go:generate ./build.sh

// linkedLib puts the archive's hash in this package's object code: Go's build cache keys a
// link on its packages' contents, not on the archives LDFLAGS names, and an unused const
// compiles to nothing.
var linkedLib = libSum

// PlainLimit caps one frame's plain text, and a whole stream's when the stream is small.
const PlainLimit = 1 << 30

// maxRatio bounds plain text against the stream past PlainLimit: far above real data (a
// 16 GB map archive inflates ~2x) and far below a deflate bomb (~1000x).
const maxRatio = 8

// MaxPlain is the most plain text a deflate stream of size bytes may inflate to.
func MaxPlain(size int64) int64 { return max(PlainLimit, maxRatio*size) }

// Backend is the preflate-rs revision ffi/Cargo.toml pins, abbreviated: a stream it failed
// on may be analyzed by the next.
const Backend = "492d1ac9749d"

// ChunkPlain is the most plain text one frame of corrections covers: memory stays bounded by
// a frame, and preflate-rs analyzes and rebuilds each frame across cores.
const ChunkPlain = 64 << 20

// ErrBlockTooBig is a stream with a block of more plain text than a chunk: frames end at
// block boundaries, so it cannot be chunked. Whole, it may still be analyzed.
var ErrBlockTooBig = errors.New("preflate: a deflate block larger than a chunk")

// ErrCorrections is a stream whose corrections pass the caller's limit.
var ErrCorrections = errors.New("preflate: corrections over the limit")

// maxFrameCorrections is preflate-rs's own limit on one chunk's corrections.
const maxFrameCorrections = 128 << 20

// The corrections input is a sequence of frames, one per chunk of the stream:
//
//	uvarint plain length, uvarint corrections length, corrections
//
// Each chunk of plain text, in order, with its corrections rebuilds the next part of the
// stream. Frame boundaries are where analysis put them; rebuilding needs only these.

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

// lent is Rust's bytes, valid only until the call that lent them is followed by another.
func lent(p *C.uint8_t, n C.size_t) []byte {
	if n == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), int(n))
}

// Stream analyzes the raw deflate stream at the start of r, size bytes at most, writing its
// plain text to plain as it goes, ChunkPlain bytes of it per frame (chunk, if positive, for
// tests). It returns the framed corrections and how many bytes of r the stream took, and
// fails once the corrections pass maxCorrections.
func Stream(r io.ReaderAt, size int64, chunk int, plain io.Writer, maxCorrections int) (corrections []byte, n int64, err error) {
	corrections, _, n, err = stream(r, size, chunk, plain, maxCorrections, false)
	return corrections, n, err
}

// StreamVerified is Stream that also rebuilds the stream from each frame's plain text and
// corrections as they come, by the recreator Rebuild uses, and fails unless every byte
// matches r: a proof that Rebuild of what it returns gives r's stream, at a fraction of
// rebuilding after, since rebuilding keeps pace with analysis on other cores.
func StreamVerified(r io.ReaderAt, size int64, chunk int, plain io.Writer, maxCorrections int) (corrections []byte, n int64, err error) {
	corrections, _, n, err = stream(r, size, chunk, plain, maxCorrections, true)
	return corrections, n, err
}

// StreamIndexed is Stream, verified as StreamVerified if verify, that also returns the
// stream's frame index (preflate@1's third input).
func StreamIndexed(r io.ReaderAt, size int64, chunk int, plain io.Writer, maxCorrections int, verify bool) (corrections []byte, x Index, n int64, err error) {
	corrections, starts, n, err := stream(r, size, chunk, plain, maxCorrections, verify)
	if err != nil {
		return nil, x, n, err
	}
	x, err = IndexOf(n, starts, corrections)
	return corrections, x, n, err
}

// Frame is where a frame of a stream starts: Plain bytes into its plain text, its record
// Corr bytes into the framed corrections, and its first bit SkipBits into byte Byte of the
// stream, whose value is Boundary (its low SkipBits bits belong to the frame before).
type Frame struct {
	Plain, Corr, Byte int64
	SkipBits          uint8
	Boundary          byte
}

func stream(r io.ReaderAt, size int64, chunk int, plain io.Writer, maxCorrections int, verify bool) (corrections []byte, starts []Frame, n int64, err error) {
	if chunk <= 0 {
		chunk = ChunkPlain
	}
	var v *verifier
	if verify {
		v = newVerifier(r)
		defer func() {
			if v != nil { // ended early: stop the check
				v.finish(-1)
			}
		}()
	}
	a := C.pf_analyzer_new(C.size_t(chunk), 0, 1) // checked by v, rebuilding, or by the caller
	charge := cost(chunk, verify, size)
	defer C.pf_analyzer_free(a)
	var frames bytes.Buffer
	var total int64 // plain text so far
	window := min(size, 16<<20)
	buf := make([]byte, window)
	for {
		if n >= size {
			return nil, nil, n, errors.New("preflate: the stream has no end")
		}
		data := buf[:min(window, size-n)]
		if _, err := r.ReadAt(data, n); err != nil && err != io.EOF {
			return nil, nil, n, err
		}
		start := Frame{Plain: total, Corr: int64(frames.Len()), Byte: n, SkipBits: uint8(C.pf_analyzer_skip_bits(a)), Boundary: data[0]}
		var corr, e C.pf_buf
		var p *C.uint8_t
		var plen, consumed C.size_t
		var done C.int
		native.acquire(charge)
		rc := call(func() C.int {
			return C.pf_analyzer_feed(a, ptr(data), C.size_t(len(data)), &corr, &p, &plen, &consumed, &done, &e)
		})
		native.release(charge)
		switch rc {
		case 0:
		case 2: // no whole block in the window: widen it
			if int64(len(data)) == size-n {
				return nil, nil, n, errors.New("preflate: the stream ends inside a block")
			}
			window *= 2
			buf = make([]byte, window)
			continue
		case 3:
			return nil, nil, n, ErrBlockTooBig
		default:
			return nil, nil, n, errors.New("preflate: " + string(take(e)))
		}
		c := take(corr)
		text := lent(p, plen)
		if consumed == 0 && len(text) == 0 && done == 0 {
			return nil, nil, n, errors.New("preflate: no progress")
		}
		starts = append(starts, start)
		n += int64(consumed)
		if total += int64(len(text)); total > MaxPlain(size) {
			return nil, nil, n, fmt.Errorf("preflate: plain text over %d bytes", MaxPlain(size))
		}
		frames.Write(binary.AppendUvarint(nil, uint64(len(text))))
		frames.Write(binary.AppendUvarint(nil, uint64(len(c))))
		frames.Write(c)
		if frames.Len() > maxCorrections {
			return nil, nil, n, fmt.Errorf("%w: past %d bytes", ErrCorrections, maxCorrections)
		}
		if v != nil {
			v.feed(text, c)
		}
		if _, err := plain.Write(text); err != nil {
			return nil, nil, n, err
		}
		if done != 0 {
			if v != nil {
				err := v.finish(n)
				v = nil
				if err != nil {
					return nil, nil, n, err
				}
			}
			return frames.Bytes(), starts, n, nil
		}
	}
}

// recreator rebuilds a stream frame by frame, several at once where the stream allows: its
// output lags the frames fed.
type recreator struct {
	rc    *C.pf_recreator
	owned bool // freed by recreate
}

func newRecreator(parallel bool) recreator {
	p := C.int(0)
	if parallel {
		p = 1
	}
	return recreator{C.pf_recreator_new(C.size_t(PlainLimit), p), true}
}

// sequentialUpTo is the largest one-frame stream Rebuild recreates on the calling thread
// rather than with a pool of a thread a core, started and joined for each stream: the
// trial server's 40 cost 2.5 ms, more than a 1 KB stream's 0.14 ms rebuild, and the pool
// wins only from about 1 MB (256 KB on a 16-core M4). The CLI's -tune rebuild-sequential
// sets it.
var sequentialUpTo atomic.Int64

func init() { sequentialUpTo.Store(1 << 20) }

// SetSequentialUpTo sets the largest one-frame stream rebuilt on one thread (1 MiB), for
// streams begun after it, and returns what it was.
func SetSequentialUpTo(n int64) (old int64) { return sequentialUpTo.Swap(n) }

func (r recreator) free() { C.pf_recreator_free(r.rc) }

// feed takes a frame and calls fn with the stream rebuilt since the last call, lent for
// the call.
func (r recreator) feed(text, corr []byte, fn func([]byte) error) error {
	var out, e C.pf_buf
	if C.pf_recreator_feed(r.rc, ptr(text), C.size_t(len(text)), ptr(corr), C.size_t(len(corr)), &out, &e) != 0 {
		return errors.New("preflate: " + string(take(e)))
	}
	defer C.pf_free(out)
	return fn(lent(out.ptr, out.len))
}

// finish calls fn with the rest of the stream, lent for the call.
func (r recreator) finish(fn func([]byte) error) error {
	var out, e C.pf_buf
	if C.pf_recreator_finish(r.rc, &out, &e) != 0 {
		return errors.New("preflate: " + string(take(e)))
	}
	defer C.pf_free(out)
	return fn(lent(out.ptr, out.len))
}

// verifier checks a recreator's output against the original stream as it comes, on a
// goroutine of its own: fed from the analysis loop, the recreator's backpressure (frames
// in flight) stalled analysis, and the two took turns instead of sharing the cores.
type verifier struct {
	rc     recreator
	orig   io.ReaderAt
	pos    int64
	buf    []byte
	frames chan [2][]byte
	done   chan error
}

func newVerifier(orig io.ReaderAt) *verifier {
	v := &verifier{rc: newRecreator(true), orig: orig, frames: make(chan [2][]byte, 2), done: make(chan error, 1)}
	go func() {
		var err error
		for f := range v.frames {
			if err == nil {
				err = v.rc.feed(f[0], f[1], v.check)
			}
		}
		if err == nil {
			err = v.rc.finish(v.check)
		}
		v.rc.free()
		v.done <- err
	}()
	return v
}

// feed queues a copy of a frame: text is lent by the analyzer.
func (v *verifier) feed(text, corr []byte) { v.frames <- [2][]byte{bytes.Clone(text), corr} }

// finish waits for every frame's check, and checks the rebuilt stream is n bytes; n < 0
// abandons the check.
func (v *verifier) finish(n int64) error {
	close(v.frames)
	err := <-v.done
	if err == nil && n >= 0 && v.pos != n {
		err = fmt.Errorf("preflate: rebuilt %d bytes of a %d-byte stream", v.pos, n)
	}
	return err
}

func (v *verifier) check(out []byte) error {
	v.buf = grow(v.buf, len(out))
	if k, err := v.orig.ReadAt(v.buf, v.pos); k < len(out) {
		return fmt.Errorf("preflate: rebuilt past the stream at %d: %v", v.pos+int64(k), err)
	}
	if !bytes.Equal(out, v.buf) {
		return fmt.Errorf("preflate: rebuilt stream differs within %d bytes from %d", len(out), v.pos)
	}
	v.pos += int64(len(out))
	return nil
}

// Rebuild writes the deflate stream that plain and the framed corrections Stream returned
// rebuild, and returns its length. Frames are recreated several at once where the stream
// allows, so output lags the frames read.
func Rebuild(plain io.Reader, corrections io.Reader, w io.Writer) (int64, error) {
	// One small frame is recreated on this thread: decided once the first frame is read
	// and nothing follows it.
	return recreate(plain, corrections, w, func(first frame, more bool) (recreator, error) {
		return newRecreator(more || int64(len(first.text)) > sequentialUpTo.Load()), nil
	})
}

// ErrNotResumable is a stream that is only rebuilt from its start: its predictor cannot be
// warmed from plain text (it is not position-determined).
var ErrNotResumable = errors.New("preflate: the stream is only rebuilt from its start")

// RebuildFrom is Rebuild from frame f on: plain and corrections hold the frames from f,
// framed as Stream gave them, first is the stream's first frame's corrections (for its
// parameters), and lead the plain text before f (its last 32 KiB matter). What it writes
// starts at byte f.Byte of the stream; a partial last byte the next frame completes is left
// out. A stream only rebuilt from its start gives ErrNotResumable.
func RebuildFrom(first, lead []byte, f Frame, plain, corrections io.Reader, w io.Writer) (int64, error) {
	var rc *C.pf_recreator
	var e C.pf_buf
	switch C.pf_recreator_resume(C.size_t(PlainLimit), 1, ptr(first), C.size_t(len(first)), ptr(lead), C.size_t(len(lead)),
		C.uint64_t(f.Plain), C.uint8_t(f.Boundary), C.uint32_t(f.SkipBits), &rc, &e) {
	case 0:
	case 2:
		return 0, ErrNotResumable
	default:
		return 0, errors.New("preflate: " + string(take(e)))
	}
	r := recreator{rc: rc} // freed here: recreate does not own it
	defer r.free()
	return recreate(plain, corrections, w, func(frame, bool) (recreator, error) { return r, nil })
}

// recreate feeds the frames in plain and corrections to the recreator start gives for the
// first (and whether more follow), and writes the stream to w. With no frames, start gets
// the zero frame.
func recreate(plain, corrections io.Reader, w io.Writer, start func(first frame, more bool) (recreator, error)) (int64, error) {
	frames, stop := readFrames(plain, corrections)
	defer close(stop)
	var n int64
	write := func(b []byte) error {
		k, err := w.Write(b)
		n += int64(k)
		return err
	}
	var rc recreator
	started := false
	defer func() {
		if started && rc.owned {
			rc.free()
		}
	}()
	fr, ok := <-frames
	for ok {
		if fr.err != nil {
			return n, fr.err
		}
		next, more := <-frames
		if !started {
			var err error
			if rc, err = start(fr, more); err != nil {
				return n, err
			}
			started = true
		}
		err := rc.feed(fr.text, fr.corr, write)
		select {
		case fr.free <- fr:
		default: // enough to reuse already
		}
		if err != nil {
			return n, err
		}
		fr, ok = next, more
	}
	if !started {
		var err error
		if rc, err = start(frame{}, false); err != nil {
			return n, err
		}
		started = true
	}
	return n, rc.finish(write)
}

// frame is one frame's plain text and corrections, or the error that ended the frames.
type frame struct {
	text, corr []byte
	err        error
	free       chan<- frame // where to hand it back once fed, for its buffers' reuse
}

// readFrames reads frames on a goroutine of its own, two ahead of the one being fed: feed
// can take a frame's recreation on its thread, and plain, read only between feeds, held
// up whatever built it (a tar of rebuilt databases ran 25% slower beneath preflate than
// alone). Closing stop lets the goroutine go once a read returns.
func readFrames(plain, corrections io.Reader) (<-chan frame, chan<- struct{}) {
	frames := make(chan frame, 2)
	free := make(chan frame, 4)
	stop := make(chan struct{})
	go func() {
		defer close(frames)
		send := func(f frame) bool {
			select {
			case frames <- f:
				return true
			case <-stop:
				return false
			}
		}
		fail := func(format string, args ...any) { send(frame{err: fmt.Errorf(format, args...)}) }
		cr := bufio.NewReader(corrections)
		for {
			plen, err := binary.ReadUvarint(cr)
			if err == io.EOF {
				break
			}
			if err != nil {
				fail("preflate: corrections: %w", err)
				return
			}
			clen, err := binary.ReadUvarint(cr)
			if err != nil {
				fail("preflate: corrections: %w", err)
				return
			}
			if plen > PlainLimit || clen > maxFrameCorrections {
				fail("preflate: a frame of %d plain and %d correction bytes", plen, clen)
				return
			}
			var f frame
			select {
			case f = <-free:
			default:
				f.free = free
			}
			f.text, f.corr = grow(f.text, int(plen)), grow(f.corr, int(clen))
			if _, err := io.ReadFull(plain, f.text); err != nil {
				fail("preflate: plain text: %w", err)
				return
			}
			if _, err := io.ReadFull(cr, f.corr); err != nil {
				fail("preflate: corrections: %w", err)
				return
			}
			if !send(f) {
				return
			}
		}
		if k, _ := io.ReadFull(plain, make([]byte, 1)); k != 0 {
			fail("preflate: plain text left over after the last frame")
		}
	}()
	return frames, stop
}

func grow(b []byte, n int) []byte {
	if cap(b) < n {
		return make([]byte, n)
	}
	return b[:n]
}

// Analyze is Stream over data in memory: the plain text, the framed corrections, and how
// many bytes of data the stream was. chunk is as for Stream.
func Analyze(data []byte, chunk int) (plain, corrections []byte, n int, err error) {
	var p bytes.Buffer
	c, k, err := Stream(bytes.NewReader(data), int64(len(data)), chunk, &p, maxFrameCorrections)
	return p.Bytes(), c, int(k), err
}

// Recreate is Rebuild in memory.
func Recreate(plain, corrections []byte) ([]byte, error) {
	var out bytes.Buffer
	_, err := Rebuild(bytes.NewReader(plain), bytes.NewReader(corrections), &out)
	return out.Bytes(), err
}

// Native is the bytes preflate-rs holds allocated now, which the Go runtime does not see.
func Native() int64 { return int64(C.pf_live()) }
