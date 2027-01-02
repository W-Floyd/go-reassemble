// Package blockpack builds files of blocks compressed one by one: what lzoblocks,
// zlibblocks and zstdblocks share, which is all but the compressor and how a recipe says what the blocks
// hold.
package blockpack

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"runtime"
	"sort"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// piece is a run of the output from off on: what segs[seg:] up to the next piece's hold, n
// bytes, compressed to packed bytes, as how says, if that is not 0.
type piece struct {
	off, n int64
	seg    int
	packed int
	how    int
}

func (p piece) size() int64 {
	if p.packed > 0 {
		return int64(p.packed)
	}
	return p.n
}

// Plan lays out an output, from its start: its blocks, and the residue, input 0, between them.
type Plan struct {
	pieces   []piece
	segs     []reassemble.Segment
	pos, res int64 // in the output, in the residue
}

// Skip gives the output up to to to the residue. It fails if that is behind what is laid out.
func (p *Plan) Skip(to int64) error {
	switch n := to - p.pos; {
	case n < 0:
		return fmt.Errorf("a run at %d, with %d bytes laid out", to, p.pos)
	case n > 0:
		p.Copy(reassemble.Segment{Input: 0, Off: p.res, Len: n})
		p.res += n
	}
	return nil
}

// Copy lays out what s holds as it is.
func (p *Plan) Copy(s reassemble.Segment) {
	p.pieces = append(p.pieces, piece{off: p.pos, n: s.Len, seg: len(p.segs)})
	p.segs = append(p.segs, s)
	p.pos += s.Len
}

// Block lays out what segs hold, end to end, compressed to packed bytes: how is for the Packer.
func (p *Plan) Block(packed, how int, segs ...reassemble.Segment) {
	pc := piece{off: p.pos, seg: len(p.segs), packed: packed, how: how}
	for _, s := range segs {
		pc.n += s.Len
	}
	p.pieces = append(p.pieces, pc)
	p.segs = append(p.segs, segs...)
	p.pos += int64(packed)
}

// Finish gives the rest of a file of size bytes to the residue, which must then be used up.
func (p *Plan) Finish(size, residue int64) error {
	if err := p.Skip(size); err != nil {
		return err
	}
	if p.res != residue {
		return fmt.Errorf("the runs leave %d bytes to the residue, which has %d", p.res, residue)
	}
	return nil
}

// Mem is about what p holds in memory.
func (p *Plan) Mem() int64 { return int64(len(p.pieces))*40 + int64(len(p.segs))*24 }

// Cached is the plan make gives, kept in env's Cache if it has one.
func Cached(env reassemble.Env, make func() (*Plan, error)) (*Plan, error) {
	cache, _ := reassemble.CacheOf(env)
	if cache != nil {
		if v, ok := cache.Get("plan"); ok {
			return v.(*Plan), nil
		}
	}
	p, err := make()
	if err == nil && cache != nil {
		cache.Put("plan", p, p.Mem())
	}
	return p, err
}

// Packer compresses blocks, one at a time.
type Packer interface {
	// Pack appends plain, compressed as its Block's how says, to dst.
	Pack(ctx context.Context, dst, plain []byte, how int) ([]byte, error)
	Close()
}

// Build writes what p lays out, its blocks compressed on every core, each with a Packer of
// its own.
func (p *Plan) Build(ctx context.Context, env reassemble.Env, inputs []reassemble.Input, w io.Writer, packer func() (Packer, error)) error {
	reassemble.PlaceInputs(ctx, inputs, made(p.pieces, p.segs, 0, p.pos))
	return pack(ctx, w, p.pieces, packer, func(ctx context.Context, w io.Writer) error {
		return reassemble.CopySegments(ctx, env, inputs, p.segs, w)
	})
}

// BuildRange writes [off, off+n) of what p lays out, compressing the blocks it overlaps.
func (p *Plan) BuildRange(ctx context.Context, inputs []reassemble.Input, off, n int64, w io.Writer, packer func() (Packer, error)) error {
	ps := p.pieces
	first := sort.Search(len(ps), func(i int) bool { return ps[i].off+ps[i].size() > off })
	last := sort.Search(len(ps), func(i int) bool { return ps[i].off >= off+n })
	if first >= last {
		return errors.New("range past the file")
	}
	end := len(p.segs)
	if last < len(ps) {
		end = ps[last].seg
	}
	part := append([]piece(nil), ps[first:last]...)
	segs := append([]reassemble.Segment(nil), p.segs[part[0].seg:end]...)
	// Copied pieces, of one segment each, are cut to the range; a block is compressed whole,
	// and its bytes cut.
	if q, s := &part[len(part)-1], &segs[len(segs)-1]; q.packed == 0 {
		q.n = min(q.n, off+n-q.off)
		s.Len = q.n
	}
	if q, s := &part[0], &segs[0]; q.packed == 0 {
		cut := off - q.off
		q.off, q.n = off, q.n-cut
		s.Off, s.Len = s.Off+cut, q.n
	}
	var plain int64
	for _, q := range part {
		plain += q.n
	}
	reassemble.PlaceInputs(ctx, inputs, made(part, segs, off, n))
	return pack(ctx, &window{w, off - part[0].off, n}, part, packer, func(ctx context.Context, w io.Writer) error {
		return reassemble.CopySegmentsRange(ctx, inputs, segs, 0, plain, w)
	})
}

// made is what [off, off+n) of ps, laid out from segs, is made of: each segment's input, and its share
// of the bytes, of a block by how much of it the segment holds.
func made(ps []piece, segs []reassemble.Segment, off, n int64) iter.Seq2[int, int64] {
	return func(yield func(int, int64) bool) {
		for i, q := range ps {
			end := len(segs)
			if i+1 < len(ps) {
				end = ps[i+1].seg - ps[0].seg
			}
			var plain, from int64
			for _, s := range segs[q.seg-ps[0].seg : end] {
				plain += s.Len
				to := q.size() * plain / max(q.n, 1)
				a, b := max(q.off+from, off), min(q.off+to, off+n)
				if from = to; a < b && !yield(int(s.Input), b-a) {
					return
				}
			}
		}
	}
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

// batchLen is about what a batch holds: at 4 KiB a block, handing them over one by one costs
// as much as compressing them.
const batchLen = 256 << 10

// part is len bytes of a batch, compressed to packed bytes, as how says, if that is not 0.
type part struct {
	len, packed, how int
	off              int64
}

type batch struct {
	in, out []byte
	parts   []part
	err     error
	done    chan struct{}
}

func (b *batch) pack(ctx context.Context, p Packer) {
	in := b.in
	b.out = b.out[:0]
	for _, q := range b.parts {
		if q.packed == 0 {
			b.out = append(b.out, in[:q.len]...)
		} else {
			n := len(b.out)
			if b.out, b.err = p.Pack(ctx, b.out, in[:q.len], q.how); b.err != nil {
				return
			}
			if got := len(b.out) - n; got != q.packed {
				b.err = fmt.Errorf("the block at %d compresses to %d bytes, it was %d", q.off, got, q.packed)
				return
			}
		}
		in = in[q.len:]
	}
}

// packing is held for each batch being compressed: every build has a worker a core, and with forty at
// once their encoders' tables took gigabytes, on no more cores.
var packing = make(chan struct{}, runtime.GOMAXPROCS(0))

var batches = sync.Pool{New: func() any { return new(batch) }}

// pack writes ps to w given what they hold, end to end, by read.
func pack(ctx context.Context, w io.Writer, ps []piece, packer func() (Packer, error), read func(context.Context, io.Writer) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	workers := runtime.GOMAXPROCS(0)
	jobs := make(chan *batch, 2*workers)
	order := make(chan *batch, 2*workers) // as jobs, for the writer
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			var p Packer // made for the first batch: a small range has few
			for b := range jobs {
				if p == nil {
					if p, b.err = packer(); b.err != nil {
						p = nil
						close(b.done)
						continue
					}
					defer p.Close()
				}
				select {
				case packing <- struct{}{}:
					b.pack(ctx, p)
					<-packing
				case <-ctx.Done():
					b.err = ctx.Err()
				}
				close(b.done)
			}
		})
	}
	var werr error
	written := make(chan struct{})
	go func() {
		defer close(written)
		for b := range order {
			<-b.done
			if werr == nil {
				if werr = b.err; werr == nil {
					_, werr = w.Write(b.out)
				}
				if werr != nil {
					cancel()
				}
			}
			batches.Put(b)
		}
	}()
	f := &feeder{ctx: ctx, ps: ps, jobs: jobs, order: order}
	err := read(ctx, f)
	if err == nil {
		err = f.flush()
	}
	if err == nil && (len(f.ps) > 0 || f.got > 0) {
		err = io.ErrUnexpectedEOF
	}
	close(jobs)
	close(order)
	wg.Wait()
	<-written
	if werr != nil {
		return werr // which cancelled the read
	}
	return err
}

// feeder is written what its pieces hold, and hands it on in batches of whole blocks.
type feeder struct {
	ctx         context.Context
	ps          []piece
	got         int64 // of ps[0], in batches already
	b           *batch
	jobs, order chan *batch
}

func (f *feeder) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if len(f.ps) == 0 {
			return 0, errors.New("more than the pieces hold")
		}
		if f.b == nil {
			f.b = batches.Get().(*batch)
			f.b.in, f.b.parts, f.b.err, f.b.done = f.b.in[:0], f.b.parts[:0], nil, make(chan struct{})
		}
		pc := f.ps[0]
		k := min(int64(len(p)), pc.n-f.got)
		if pc.packed == 0 {
			k = min(k, batchLen)
		}
		f.b.in = append(f.b.in, p[:k]...)
		p = p[k:]
		f.got += k
		if pc.packed == 0 {
			f.b.parts = append(f.b.parts, part{len: int(k)})
		}
		if f.got == pc.n {
			if pc.packed > 0 {
				f.b.parts = append(f.b.parts, part{int(pc.n), pc.packed, pc.how, pc.off})
			}
			f.ps, f.got = f.ps[1:], 0
		} else if pc.packed > 0 {
			continue // a block is not split between batches
		}
		if len(f.b.in) >= batchLen {
			if err := f.flush(); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

func (f *feeder) flush() error {
	if f.b == nil {
		return nil
	}
	if err := f.ctx.Err(); err != nil {
		return err
	}
	// The writer drains order whatever fails, so neither send blocks for good.
	f.order <- f.b
	f.jobs <- f.b
	f.b = nil
	return nil
}
