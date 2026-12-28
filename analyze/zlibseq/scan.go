package zlibseq

import (
	"bytes"
	"context"
	"errors"
	"io"

	"github.com/klauspost/compress/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/ops/zlibseq"
)

var ScanID = reassemble.OpID{Name: "zlibseq-scan", Version: 1}

// KindPlain is the streams' plain text, end to end: not a file, but what a release shares
// with the next, where their streams are all new.
const KindPlain = "zlibseq-plain"

const (
	minScan    = 1 << 20
	minStreams = 16 // a file of fewer is something else, holding zlib
	// probeLen is what is read at the start, the middle and the end of a file to judge it.
	probeLen   = 512 << 10
	probePlain = 8 << 20 // most looked at of what each holds
	// minCovered is the least share of that which must be streams.
	minCovered = 0.2
	// sampled is of how many parts one is compressed as a store would, to say what the plain
	// text costs. Three places do not: by those, a file it saved 1% of was to save 12%.
	sampled = 8
	// indexLen is about what a stream takes in the index.
	indexLen = 6
	// ahead is read past the bytes streams are looked for in, for the end of the last.
	ahead = 256 << 10
)

// Scan is for files of zlib streams that nothing says the places of. It takes a file whose
// streams' plain text, compressed as a store does, is no larger than they are: often it is
// little smaller, and what is saved is by deltas of it, which the streams have none of. One it
// leaves whole might have been worth it for those.
type Scan struct{}

func (Scan) ID() reassemble.OpID { return ScanID }

func (Scan) Parallel() string { return "streams found, decompressed and compared on every core" }

// Role: its children are synthetic, a re-encoding of a file already found, for space.
func (Scan) Role() reassemble.Role { return reassemble.Compact }

// SniffsHintOnly: such a file may start with anything.
func (Scan) SniffsHintOnly() {}

// Sniff leaves out what a container knows the format of.
func (Scan) Sniff(_ []byte, size int64, hint reassemble.Hint) bool {
	return size >= minScan && hint.Kind == ""
}

func (Scan) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	p, ok, err := probe(obj, obj.Size())
	if err != nil || !ok {
		return nil, err
	}
	spans, c, err := scan(ctx, obj, obj.Size(), p)
	if err != nil || len(spans) < minStreams || c.plain > maxRatio*obj.Size() || c.packed > c.streams {
		return nil, err
	}
	pr, pw := io.Pipe()
	type result struct {
		index []byte
		err   error
	}
	done := make(chan result, 1)
	go func() {
		index, err := inflateSpans(ctx, obj, spans, p, false, pw)
		pw.CloseWithError(err)
		done <- result{index, err}
	}()
	in, err := emit.ChildAsync(pr, reassemble.Hint{Path: obj.Hint().Path, Kind: KindPlain, Synthetic: true, Data: true})()
	pr.CloseWithError(errors.New("zlibseq: plain text no longer read"))
	r := <-done
	if r.err != nil && !errors.Is(r.err, io.ErrClosedPipe) {
		return nil, r.err
	}
	if err != nil {
		return nil, err
	}
	return propose(ctx, obj, emit, p, in, r.index)
}

// probe reads a little of a file, and reports whether it is worth scanning and the zlib
// settings to do it with.
func probe(r io.ReaderAt, size int64) (zlib.Params, bool, error) {
	f, err := zlib.NewInflater()
	if err != nil {
		return zlib.Params{}, false, err
	}
	defer f.Close()
	var streams, plains [][]byte
	var buf []byte
	var read, covered int64
	for i, off := range []int64{0, (size - probeLen) / 2, size - probeLen} {
		b := make([]byte, probeLen)
		if err := readAt(r, b, off); err != nil {
			return zlib.Params{}, false, err
		}
		if i == 0 && bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")) {
			return zlib.Params{}, false, nil
		}
		at, plain := 0, 0
		for plain < probePlain {
			k := header(b[at:])
			if k < 0 {
				at = len(b)
				break
			}
			at += k
			out, n, err := f.InflatePrefix(buf[:0], b[at:], zlibseq.MaxStream)
			if buf = out; err != nil {
				at++
				continue
			}
			streams, plains = append(streams, b[at:at+n]), append(plains, bytes.Clone(out))
			plain += len(out)
			covered += int64(n)
			at += n
		}
		read += int64(at)
	}
	if len(streams) == 0 || float64(covered) < minCovered*float64(read) {
		return zlib.Params{}, false, nil
	}
	return settingsFor(streams, plains)
}

// settingsFor finds the zlib settings that give back most of streams, up to samples of them
// from all along.
func settingsFor(streams, plains [][]byte) (zlib.Params, bool, error) {
	var ss, ps [][]byte
	step := max(1, len(streams)/samples)
	for i := 0; i < len(streams); i += step {
		ss, ps = append(ss, streams[i]), append(ps, plains[i])
	}
	for _, c := range zlib.Candidates(15) {
		n := 0
		for i := range ss {
			_, ok, err := zlib.Identify(ss[i], ps[i], []zlib.Params{c})
			if err != nil {
				return c, false, err
			}
			if ok {
				n++
			}
		}
		if 2*n > len(ss) {
			return c, true, nil
		}
	}
	return zlib.Params{}, false, nil
}

// header is where in b a stream may start, by the two bytes zlib starts one with at a window
// of 32 KiB, or -1.
func header(b []byte) int {
	for at := 0; ; at++ {
		k := bytes.IndexByte(b[at:], 0x78)
		if at += k; k < 0 || at+1 >= len(b) {
			return -1
		}
		switch b[at+1] {
		case 0x01, 0x5e, 0x9c, 0xda:
			return at
		}
	}
}

// cost is of a scan's streams: all their plain text, and of some parts of the file, their
// bytes and what a store would keep of their plain text and index instead.
type cost struct{ plain, streams, packed int64 }

// scan finds the streams of r that p gives back, in order and apart. Each core looks from
// the start of a part of the file, which may be within a stream: what it takes for one
// there would have to inflate to its checksum, and goes if the stream before it runs into it.
func scan(ctx context.Context, r io.ReaderAt, size int64, p zlib.Params) (spans []span, c cost, err error) {
	z, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, c, err
	}
	defer z.Close()
	type part struct {
		found []span
		cost
	}
	end := int64(0)
	parts := int((size + readBytes - 1) / readBytes)
	// Past this it is refused, and what is left need not be looked at.
	tooMuch := errors.New("inflates too much")
	err = ordered(ctx, p, parts, func(w *worker, i int) (pt part, err error) {
		from := int64(i) * readBytes
		var each func(plain []byte)
		if i%sampled == 0 {
			each = func(plain []byte) { pt.packed += int64(len(z.EncodeAll(plain, nil))) }
		}
		pt.found, err = w.find(r, from, min(from+readBytes, size), size, each)
		for _, s := range pt.found {
			if each != nil {
				pt.streams += s.n
				pt.packed += indexLen
			}
		}
		return pt, err
	}, func(i int, pt part) error {
		for _, s := range pt.found {
			if s.off >= end {
				spans, end = append(spans, s), s.off+s.n
				c.plain += s.plain
			}
		}
		c.streams += pt.streams
		c.packed += pt.packed
		if c.plain > maxRatio*size {
			return tooMuch
		}
		reassemble.Report(ctx, int64(i+1)*readBytes, 2*size) // then they are inflated
		return nil
	})
	if errors.Is(err, tooMuch) {
		return nil, c, nil
	}
	return spans, c, err
}

// find is the streams that start in [from, to). each, if not nil, is given the plain text of
// those looked at, about 1 MiB at a time, lent for the call.
func (w *worker) find(r io.ReaderAt, from, to, size int64, each func([]byte)) ([]span, error) {
	b := make([]byte, min(to+ahead, size)-from)
	if err := readAt(r, b, from); err != nil {
		return nil, err
	}
	var found, batch []span
	var plain, made []byte
	var ends []int64
	compare := func() error {
		if each != nil {
			each(plain)
		}
		out, outs, err := w.def.DeflateEach(made[:0], plain, ends)
		if err != nil {
			return err
		}
		at := int64(0)
		for i, s := range batch {
			if bytes.Equal(out[at:outs[i]], b[s.off-from:][:s.n]) {
				found = append(found, s)
			}
			at = outs[i]
		}
		made, plain, ends, batch = out, plain[:0], ends[:0], batch[:0]
		return nil
	}
	for at := int64(0); at < to-from; {
		k := header(b[at:min(to-from+1, int64(len(b)))])
		if k < 0 {
			break
		}
		at += int64(k)
		out, n, err := w.inf.InflatePrefix(w.buf[:0], b[at:], zlibseq.MaxStream)
		w.buf = out
		if have := from + int64(len(b)); errors.Is(err, zlib.ErrShort) && have < size && int64(len(b))-at < 2*zlibseq.MaxStream {
			more := make([]byte, min(int64(len(b)), size-have)) // as much again
			if err := readAt(r, more, have); err != nil {
				return nil, err
			}
			b = append(b, more...)
			continue
		}
		if err != nil {
			at++
			continue
		}
		plain = append(plain, out...)
		ends = append(ends, int64(len(plain)))
		batch = append(batch, span{from + at, int64(n), int64(len(out))})
		at += int64(n)
		if len(plain) >= readBytes {
			if err := compare(); err != nil {
				return nil, err
			}
		}
	}
	err := compare()
	return found, err
}
