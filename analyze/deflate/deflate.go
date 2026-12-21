// Package deflate decomposes a raw deflate stream, which a container (zip, gzip) emits with
// Hint.Kind "deflate", into its plain content and preflate corrections.
package deflate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"

	"github.com/klauspost/compress/flate"

	reassemble "github.com/W-Floyd/go-reassemble"
	izlib "github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
	zlibop "github.com/W-Floyd/go-reassemble/ops/zlib"
)

var ID = reassemble.OpID{Name: "deflate", Version: 1}

// Kind is the hint containers give raw deflate streams.
const Kind = "deflate"

// maxCorrections is the largest share of the stream the corrections may be. Past it the
// stream is no better stored as its content: preflate does not know its compressor, and
// every read would pay for a rebuild that saves little.
const maxCorrections = 0.25

// minCorrections is corrections always allowed: preflate's are 24 to 38 bytes even for a
// stream that needs none, which would hold every stream under ~150 bytes past the share.
const minCorrections = 64

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string {
	return "a stream of ParallelGroup or more: groups analyzed at once (ParallelWorkers)"
}

// KindFingerprint is preflate's backend for a stream: one left opaque is tried again by the
// next.
func (Analyzer) KindFingerprint(kind string) string {
	if kind != Kind {
		return ""
	}
	return preflate.Backend
}

func (Analyzer) Sniff(_ []byte, size int64, hint reassemble.Hint) bool {
	return hint.Kind == Kind && size > 0
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	// Asked to propose anything but preflate (a redo moving its recipes), it tries the rest.
	noPreflate := reassemble.Avoided(ctx, obj, preflate.ID)
	if obj.Size() <= ZlibUpTo {
		if p, err := byZlib(obj, emit); p != nil || err != nil {
			return p, err
		}
	}
	if RankflateFrom > 0 && obj.Size() >= RankflateFrom {
		p, err := byRankflate(ctx, obj, emit)
		if err == nil || ctx.Err() != nil || noPreflate {
			return p, err
		}
		reassemble.LogOf(ctx).Warn("deflate: rankflate failed, analyzing with preflate", "object", obj.Hint().Path, "size", obj.Size(), "err", err)
		rankflateFallbacks.Add(1)
	}
	if noPreflate {
		return nil, errors.New("deflate: neither zlib nor rankflate takes it, and preflate is avoided")
	}
	// Held, the stream's bytes stay until the alias step's rebuild proves the recipe, so
	// frames are not rebuilt as they are analyzed.
	held := emit.HoldForProof(obj.Size())
	verify := !held
	run := stream
	if obj.Size() > splitAbove {
		run = split
	}
	var p reassemble.InputSpec
	var corr []byte
	var x preflate.Index
	var err error
	frame := PreflateFrame
	if ParallelWorkers > 0 && obj.Size() >= ParallelGroup {
		// Any failure but too many corrections is analyzed again in order: at worst, as before.
		var groups int
		p, corr, x, groups, err = parallel(ctx, obj, emit, verify)
		log := reassemble.LogOf(ctx).With("object", obj.Hint().Path, "size", obj.Size(), "groups", groups)
		if err != nil && !errors.Is(err, preflate.ErrCorrections) && ctx.Err() == nil {
			log.Warn("deflate: resumed analysis failed, analyzing in order", "err", err)
			parallelFallbacks.Add(1)
			p, corr, x, err = run(ctx, obj, emit, frame, verify)
		} else if err == nil {
			log.Info("deflate: analyzed in groups at once")
		}
	} else {
		p, corr, x, err = run(ctx, obj, emit, frame, verify)
	}
	if errors.Is(err, errInflate) {
		p, corr, x, err = stream(ctx, obj, emit, frame, verify)
	}
	if errors.Is(err, preflate.ErrBlockTooBig) && frame < preflateRetry {
		// A block holds more plain text than a frame: zlib's can hold 4-8 MiB of runs.
		frameRetries.Add(1)
		frame = preflateRetry
		p, corr, x, err = run(ctx, obj, emit, frame, verify)
		if errors.Is(err, errInflate) {
			p, corr, x, err = stream(ctx, obj, emit, frame, verify)
		}
	}
	if errors.Is(err, preflate.ErrBlockTooBig) {
		// One block holds more plain text than a frame: the stream goes whole into one frame,
		// held in memory as before streaming, up to preflate.PlainLimit.
		p, corr, x, err = stream(ctx, obj, emit, preflate.PlainLimit, verify)
	}
	if err != nil {
		return nil, err
	}
	var c reassemble.InputSpec
	if len(corr) <= reassemble.MaxInline {
		c, err = emit.Data(corr)
	} else {
		c, err = emit.Raw(bytes.NewReader(corr))
	}
	if err != nil {
		return nil, err
	}
	var xi reassemble.InputSpec
	if b := x.Encode(); len(b) <= reassemble.MaxInline {
		xi, err = emit.Data(b)
	} else {
		xi, err = emit.Raw(bytes.NewReader(b))
	}
	if err != nil {
		return nil, err
	}
	// Unheld, analysis rebuilt the stream from these very plain text and corrections.
	return &reassemble.Proposal{Op: preflate.ID, Params: struct{}{}, Inputs: []reassemble.InputSpec{p, c, xi}, Verified: verify, Provisional: held}, nil
}

// reportEnd tells obj's container, if it asked (Hint.End), that its stream ends at n.
func reportEnd(obj reassemble.Object, n int64) {
	if f := obj.Hint().End; f != nil {
		f(n)
	}
}

// PreflateFrame is the plain text per preflate frame: a range read rebuilds at least one, at
// about 6 ms a MiB. On four gzipped release archives of 12-60 MB, 4 MiB frames took 0.2-0.6%
// more corrections than 64 MiB ones and analyzed and rebuilt faster, across more cores; a cold
// 16 KiB range cost 23-30 ms against 200-310 ms. 1 MiB is too small for some streams' blocks.
var PreflateFrame = 4 << 20

// preflateRetry is the frame a stream with a block past PreflateFrame is analyzed in again,
// before it goes whole into one.
var preflateRetry = preflate.ChunkPlain

// Counts, for tests: analyses retried in larger frames for a block past PreflateFrame.
var frameRetries atomic.Int64

// stream analyzes obj in frames of chunk bytes of plain text (0: preflate.ChunkPlain), and
// stores the plain text as a child as preflate produces it: a stream is never whole in
// memory. Corrections past the share allowed stop it early. A failure stores no child: its
// pipe closes with it. Members a streamed child had stored by then are left, unreferenced
// until a GC.
func stream(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter, chunk int, verify bool) (reassemble.InputSpec, []byte, preflate.Index, error) {
	pr, pw := io.Pipe()
	var corr []byte
	var x preflate.Index
	var n int64
	var aerr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		corr, x, n, aerr = preflate.StreamIndexed(reassemble.ReportReads(ctx, obj, obj.Size()), obj.Size(), chunk, pw, max(minCorrections, int(maxCorrections*float64(obj.Size()))), verify)
		pw.CloseWithError(aerr)
	}()
	p, err := emit.Child(pr, reassemble.Hint{Path: obj.Hint().Path})
	pr.CloseWithError(errors.New("deflate: plain text no longer read")) // unblocks Stream if Child gave up
	<-done
	if aerr == nil {
		reportEnd(obj, n)
	}
	if aerr != nil {
		return p, nil, x, aerr
	}
	if err != nil {
		return p, nil, x, err
	}
	if n != obj.Size() {
		return p, nil, x, fmt.Errorf("the stream ends at %d of %d bytes", n, obj.Size())
	}
	return p, corr, x, nil
}

// ZlibUpTo is the largest stream tried as zlib's own (0: none): zlib analyzes and rebuilds
// on one core, preflate across all of them, and on an M4 preflate is faster from about 1 MB
// of plain text (11.5 against 9.5 ms to rebuild 1 MB; 2.8 against 3.4 ms at 256 KB). The
// crossover depends on the machine: the CLI's -tune zlib-upto sets it.
var ZlibUpTo int64 = 256 << 10

// byZlib proposes zlib@1 for a stream the pinned zlib reproduces exactly at one of the
// settings it is mostly used at (internal/zlib.Likely), and nil for any other: no
// corrections, and an eighth of preflate's time for a stream of a few KB.
func byZlib(obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	stream := make([]byte, size)
	if _, err := obj.ReadAt(stream, 0); err != nil && err != io.EOF {
		return nil, err
	}
	br := bytes.NewReader(stream) // a ByteReader: flate reads no further than the stream
	limit := preflate.MaxPlain(size)
	plain, err := io.ReadAll(io.LimitReader(flate.NewReader(br), limit+1))
	if err == nil && int64(len(plain)) <= limit {
		reportEnd(obj, size-int64(br.Len()))
	}
	if err != nil || int64(len(plain)) > limit || br.Len() != 0 {
		return nil, nil // not one whole stream: preflate says why
	}
	zp, ok, err := izlib.Identify(stream, plain, izlib.Likely(-15))
	if err != nil || !ok {
		return nil, err
	}
	in, err := emit.Child(bytes.NewReader(plain), reassemble.Hint{Path: obj.Hint().Path})
	if err != nil {
		return nil, err
	}
	// Identify compressed all of plain with the op's own encoder and compared every byte.
	return &reassemble.Proposal{Op: zlibop.ID, Params: zp, Inputs: []reassemble.InputSpec{in}, Verified: true}, nil
}

// splitAbove is the stream size past which split, not stream, analyzes it.
var splitAbove int64 = preflate.ChunkPlain

// errInflate is a stream compress/flate cannot inflate though preflate may: stream then.
var errInflate = errors.New("deflate: inflating")

// split is stream for a large stream: the child gets its plain text from klauspost's flate,
// many times faster than preflate, so it is analyzed while preflate still works out the
// corrections from the same stream; the two plain texts must hash the same. Each side is a
// core's work, and the slower sets the pace: on a CPU without SHA instructions sha256 took
// a quarter to a third of each, blake3 a fraction; klauspost's flate inflated a map gzip
// 30% faster than compress/flate. Unlike stream, a
// failure may leave the child stored, unreferenced until a GC: worth it only for a stream
// whose child is large enough to take long itself.
func split(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter, chunk int, verify bool) (reassemble.InputSpec, []byte, preflate.Index, error) {
	size := obj.Size()
	pr, pw := io.Pipe()
	var inflated []byte
	var ierr error
	idone := make(chan struct{})
	go func() {
		defer close(idone)
		h := reassemble.HashBLAKE3.New()
		limit := preflate.MaxPlain(size)
		n, err := io.Copy(io.MultiWriter(pw, h), io.LimitReader(flate.NewReader(io.NewSectionReader(obj, 0, size)), limit+1))
		switch {
		case err != nil && !errors.Is(err, io.ErrClosedPipe):
			ierr = fmt.Errorf("%w: %w", errInflate, err)
		case n > limit:
			ierr = fmt.Errorf("deflate: plain text over %d bytes", limit)
		}
		inflated = h.Sum(nil)
		pw.CloseWithError(ierr)
	}()
	var stop atomic.Bool
	ph := reassemble.HashBLAKE3.New()
	var corr []byte
	var x preflate.Index
	var n int64
	var aerr error
	pdone := make(chan struct{})
	go func() {
		defer close(pdone)
		corr, x, n, aerr = preflate.StreamIndexed(reassemble.ReportReads(ctx, obj, size), size, chunk, stoppable{ph, &stop}, max(minCorrections, int(maxCorrections*float64(size))), verify)
		if aerr != nil {
			pr.CloseWithError(aerr) // fails the child too, if it is still reading
		}
	}()
	p, err := emit.Child(pr, reassemble.Hint{Path: obj.Hint().Path})
	pr.CloseWithError(errors.New("deflate: plain text no longer read"))
	if err != nil {
		stop.Store(true)
	}
	<-idone
	<-pdone
	if aerr == nil {
		reportEnd(obj, n)
	}
	switch {
	case aerr != nil:
		return p, nil, x, aerr
	case ierr != nil:
		return p, nil, x, ierr
	case err != nil:
		return p, nil, x, err
	case n != size:
		return p, nil, x, fmt.Errorf("the stream ends at %d of %d bytes", n, size)
	case !bytes.Equal(ph.Sum(nil), inflated):
		return p, nil, x, errors.New("deflate: preflate's plain text differs from compress/flate's")
	}
	return p, corr, x, nil
}

// stoppable is a writer that fails once stop is set, ending the preflate pass writing to it.
type stoppable struct {
	w    io.Writer
	stop *atomic.Bool
}

func (s stoppable) Write(p []byte) (int, error) {
	if s.stop.Load() {
		return 0, errors.New("deflate: stopped")
	}
	return s.w.Write(p)
}
