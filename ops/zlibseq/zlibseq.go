// Package zlibseq is the zlibseq@1 op: a file of zlib streams one after another among other
// bytes, as map tiles and search indexes are kept, from the streams' plain text and the rest.
// inputs: [plain, residue, index]: plain is every stream's plain text, end to end; residue is
// every byte of the file outside the streams, in order; index is, for each stream, the residue
// bytes before it, its plain text's length and its own, as uvarints. A stream with no length
// of its own is one the residue has, only its plain text given: it builds nothing. params:
// {"level", "windowBits", "memLevel", "strategy"}, as deflateInit2 takes them, of the pinned
// zlib (internal/zlib), by which each stream is its plain text compressed.
package zlibseq

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/zlib"
)

var ID = reassemble.OpID{Name: "zlibseq", Version: 1}

type Params = zlib.Params

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Files of many zlib streams, compressed again"
}

func (Op) Parallel() string { return "Build and BuildRange: streams compressed on every core" }

func (Op) RangeCost() string {
	return "the streams in it, compressed from just their plain text; index cached"
}

// Estimate: level 6 on every core; 16 fast ones gave 480 MB/s.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 200e6} }

func parse(params json.RawMessage) (Params, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, err
	}
	switch {
	case p.Level < 0 || p.Level > 9:
		return p, fmt.Errorf("level %d", p.Level)
	case p.WindowBits < 8 || p.WindowBits > 15:
		return p, fmt.Errorf("windowBits %d", p.WindowBits)
	case p.MemLevel < 1 || p.MemLevel > 9:
		return p, fmt.Errorf("memLevel %d", p.MemLevel)
	case p.Strategy < 0 || p.Strategy > 4:
		return p, fmt.Errorf("strategy %d", p.Strategy)
	}
	return p, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, err := parse(params); err != nil {
		return err
	}
	switch {
	case len(inputs) != 3:
		return fmt.Errorf("want inputs [plain, residue, index], got %d", len(inputs))
	case inputs[1] > size:
		return fmt.Errorf("residue of %d bytes for a %d-byte file", inputs[1], size)
	case inputs[2] > MaxIndex:
		return fmt.Errorf("index of %d bytes", inputs[2])
	}
	return nil // the index is checked as it is read
}

func (o Op) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	return o.BuildRange(ctx, env, params, inputs, size, 0, size, w)
}

// BuildRange compresses the streams [off, off+n) overlaps. With a Cache, the index is read once.
func (Op) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	pl, err := planOf(env, inputs, size)
	if err != nil || n == 0 {
		return err
	}
	return pl.build(ctx, p, inputs, off, off+n, w)
}

const (
	// A batch is what a worker compresses in one call: one a stream cost the scheduler more
	// than compressing streams of 3 KiB.
	batchPlain   = 1 << 20
	batchStreams = 4096
)

type batch struct {
	ss    []Stream
	plain []byte  // of those of ss with a length
	ends  []int64 // in plain, theirs
	img   []byte
	outs  []int64 // in img, as ends
	err   error
	done  chan struct{}
}

var batches = sync.Pool{New: func() any { return new(batch) }}

// build writes [off, end) of what pl lays out.
func (pl *plan) build(ctx context.Context, p Params, inputs []reassemble.Input, off, end int64, w io.Writer) error {
	from, err := pl.before(off)
	if err != nil {
		return err
	}
	// to is past the last stream the range reaches: from there on it is residue.
	to := from
	for to.at < int64(len(pl.index)) {
		q := to
		s, err := pl.next(&q)
		if err != nil {
			return err
		}
		if to.out+s.Gap >= end {
			break
		}
		to = q
	}
	// The range may start well into a gap, or into the residue after the last stream.
	lead := off - from.out
	if from.at < to.at {
		q := from
		s, err := pl.next(&q)
		if err != nil {
			return err
		}
		lead = min(lead, s.Gap)
	}
	tail := max(0, end-to.out)
	rr, err := inputs[1].OpenRange(from.res+lead, to.res-from.res+tail-lead)
	if err != nil {
		return err
	}
	defer rr.Close()
	if from.at == to.at {
		tail -= lead
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	workers := int(min(int64(runtime.GOMAXPROCS(0)), 1+max((to.at-from.at)/batchStreams, (to.plain-from.plain)/batchPlain)))
	jobs := make(chan *batch, workers)
	order := make(chan *batch, workers) // as jobs, for the writer
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			var d *zlib.Deflater // made for the first batch: a small range has one
			for b := range jobs {
				if d == nil {
					if d, b.err = zlib.NewDeflater(p); b.err == nil {
						defer d.Close()
					}
				}
				if b.err == nil {
					b.img, b.outs, b.err = d.DeflateEach(b.img[:0], b.plain, b.ends)
				}
				close(b.done)
			}
		})
	}
	fed := false // written before order closes, read after
	written := make(chan error, 1)
	go func() {
		bw := bufio.NewWriterSize(&window{w, off - from.out - lead, end - off}, 256<<10)
		res := bufio.NewReaderSize(rr, 256<<10)
		var werr error
		for b := range order {
			<-b.done
			if werr == nil {
				if werr = b.write(bw, res, &lead); werr != nil {
					cancel()
				}
			}
			batches.Put(b)
		}
		if werr == nil && fed {
			_, werr = io.CopyN(bw, res, tail)
		}
		if werr == nil {
			werr = bw.Flush()
		}
		written <- werr
	}()
	err = pl.feed(ctx, inputs[0], from, to, func(b *batch) {
		// The writer drains order whatever fails, so neither send blocks for good.
		order <- b
		jobs <- b
	})
	fed = err == nil
	close(jobs)
	close(order)
	wg.Wait()
	if werr := <-written; werr != nil && (err == nil || errors.Is(err, context.Canceled)) {
		return werr // which cancelled the feed
	}
	return err
}

// feed reads the plain text of the streams from from to to, and hands it on in batches.
func (pl *plan) feed(ctx context.Context, plain reassemble.Input, from, to place, send func(*batch)) error {
	if from.at == to.at {
		return nil
	}
	r, err := plain.OpenRange(from.plain, to.plain-from.plain)
	if err != nil {
		return err
	}
	defer r.Close()
	br := bufio.NewReaderSize(r, 256<<10)
	for p := from; p.at < to.at; {
		if err := ctx.Err(); err != nil {
			return err
		}
		b := batches.Get().(*batch)
		b.ss, b.plain, b.ends, b.err, b.done = b.ss[:0], b.plain[:0], b.ends[:0], nil, make(chan struct{})
		for p.at < to.at && len(b.plain) < batchPlain && len(b.ss) < batchStreams {
			s, err := pl.next(&p)
			if err != nil {
				return err
			}
			at := len(b.plain)
			b.plain = slices.Grow(b.plain, int(s.Plain))[:at+int(s.Plain)]
			if _, err := io.ReadFull(br, b.plain[at:]); err != nil {
				return fmt.Errorf("zlibseq: plain text: %w", err)
			}
			if s.Len == 0 {
				b.plain = b.plain[:at]
			} else {
				b.ends = append(b.ends, int64(len(b.plain)))
			}
			b.ss = append(b.ss, s)
		}
		send(b)
	}
	return nil
}

// write writes b's streams, each after its gap, the first of the build's lacking its lead.
func (b *batch) write(w io.Writer, res io.Reader, lead *int64) error {
	if b.err != nil {
		return b.err
	}
	outs, at := b.outs, int64(0)
	for _, s := range b.ss {
		if n := s.Gap - *lead; n > 0 {
			if _, err := io.CopyN(w, res, n); err != nil {
				return fmt.Errorf("zlibseq: residue: %w", err)
			}
		}
		*lead = 0
		if s.Len == 0 {
			continue
		}
		if outs[0]-at != s.Len {
			return fmt.Errorf("zlibseq: a stream of %d bytes compresses to %d", s.Len, outs[0]-at)
		}
		if _, err := w.Write(b.img[at:outs[0]]); err != nil {
			return err
		}
		at, outs = outs[0], outs[1:]
	}
	return nil
}

// window passes on n bytes after the first skip.
type window struct {
	w       io.Writer
	skip, n int64
}

func (w *window) Write(p []byte) (int, error) {
	k := min(w.skip, int64(len(p)))
	w.skip -= k
	b := p[k:]
	b = b[:min(w.n, int64(len(b)))]
	w.n -= int64(len(b))
	if len(b) > 0 {
		if _, err := w.w.Write(b); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}
