// Package lzoblocks is the lzoblocks@1 op: a file of blocks compressed one by one with
// LZO1X-999, as mkfs.ubifs writes, from what they hold and everything else. inputs: [residue,
// runs, files...]: residue is every byte no run gives, in order; runs are Runs as EncodeRuns
// writes them, sorted by Off and not overlapping. params: {"level": n}, the compressor's
// level, 1 to 9.
package lzoblocks

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sort"
	"sync"

	"github.com/W-Floyd/go-lzo/lzo1x"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "lzoblocks", Version: 1}

const (
	// MaxBlock is the most a compressed run may hold: it is compressed in memory.
	MaxBlock = 1 << 20
	// MaxRuns bounds the runs, which Build holds in memory.
	MaxRuns = 1 << 26

	runLen = 28
	files  = 2 // the first input that is a file
)

// Run says the output has, at Off, the Len bytes at InputOff of input Input: compressed to
// Packed bytes, or as they are if Packed is 0.
type Run struct {
	Off, InputOff      int64
	Input, Len, Packed uint32
}

func (r Run) size() int64 {
	if r.Packed > 0 {
		return int64(r.Packed)
	}
	return int64(r.Len)
}

// EncodeRuns is the runs input: each run's Off, InputOff, Input, Len and Packed,
// little-endian, the first two of 8 bytes and the others of 4.
func EncodeRuns(runs []Run) []byte {
	le := binary.LittleEndian
	b := make([]byte, 0, runLen*len(runs))
	for _, r := range runs {
		b = le.AppendUint64(b, uint64(r.Off))
		b = le.AppendUint64(b, uint64(r.InputOff))
		b = le.AppendUint32(b, r.Input)
		b = le.AppendUint32(b, r.Len)
		b = le.AppendUint32(b, r.Packed)
	}
	return b
}

type Params struct {
	Level int `json:"level"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Estimate: LZO1X-999 level 8 on every core of a small machine.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 150e6} }

func (Op) Parallel() string { return "Build: blocks compressed on every core" }

func (Op) RangeCost() string {
	return "the blocks in it, compressed from just what they hold; runs cached"
}

func parse(params json.RawMessage) (Params, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, err
	}
	if p.Level < 1 || p.Level > 9 {
		return p, fmt.Errorf("level %d", p.Level)
	}
	return p, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, err := parse(params); err != nil {
		return err
	}
	switch {
	case len(inputs) < files:
		return fmt.Errorf("want inputs [residue, runs, files...], got %d", len(inputs))
	case inputs[0] > size:
		return fmt.Errorf("residue of %d bytes for a %d-byte file", inputs[0], size)
	case inputs[1]%runLen != 0 || inputs[1]/runLen > MaxRuns:
		return fmt.Errorf("runs of %d bytes", inputs[1])
	}
	return nil // the runs are checked as they are read
}

// piece is a run of the output from off on: len bytes of an input, compressed to packed
// bytes if that is not 0.
type piece struct {
	off    int64
	from   reassemble.Segment
	packed int
}

func (p piece) size() int64 {
	if p.packed > 0 {
		return int64(p.packed)
	}
	return p.from.Len
}

// plan lays out the output: its runs, and the residue between them.
func plan(inputs []reassemble.Input, size int64) ([]piece, error) {
	r, err := inputs[1].Open()
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	ps := make([]piece, 0, 2*len(b)/runLen+1)
	var pos, res int64 // in the output, in the residue
	residue := func(to int64) {
		if n := to - pos; n > 0 {
			ps = append(ps, piece{off: pos, from: reassemble.Segment{Input: 0, Off: res, Len: n}})
			pos, res = to, res+n
		}
	}
	for i := 0; len(b) >= runLen; i, b = i+1, b[runLen:] {
		r := Run{int64(le.Uint64(b)), int64(le.Uint64(b[8:])), le.Uint32(b[16:]), le.Uint32(b[20:]), le.Uint32(b[24:])}
		switch {
		case r.Off < pos || r.Off > size || r.size() > size-r.Off:
			return nil, fmt.Errorf("run %d is out of order or past the file", i)
		case r.Len == 0 || r.Packed > 0 && r.Len > MaxBlock:
			return nil, fmt.Errorf("run %d is of %d bytes", i, r.Len)
		case r.Input < files || int64(r.Input) >= int64(len(inputs)):
			return nil, fmt.Errorf("run %d: no file %d", i, r.Input)
		case r.InputOff < 0 || r.InputOff > inputs[r.Input].Size()-int64(r.Len):
			return nil, fmt.Errorf("run %d reads past input %d", i, r.Input)
		}
		residue(r.Off)
		ps = append(ps, piece{pos, reassemble.Segment{Input: int64(r.Input), Off: r.InputOff, Len: int64(r.Len)}, int(r.Packed)})
		pos += r.size()
	}
	residue(size)
	if res != inputs[0].Size() {
		return nil, fmt.Errorf("the runs leave %d bytes to the residue, which has %d", res, inputs[0].Size())
	}
	return ps, nil
}

func segments(ps []piece) (segs []reassemble.Segment, n int64) {
	segs = make([]reassemble.Segment, len(ps))
	for i, p := range ps {
		segs[i] = p.from
		n += p.from.Len
	}
	return segs, n
}

func (Op) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	ps, err := plan(inputs, size)
	if err != nil {
		return err
	}
	segs, _ := segments(ps)
	return pack(ctx, w, ps, p.Level, func(ctx context.Context, w io.Writer) error {
		return reassemble.CopySegments(ctx, env, inputs, segs, w)
	})
}

// BuildRange compresses the blocks [off, off+n) overlaps. With a Cache, the runs are read once.
func (Op) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil || n == 0 {
		return err
	}
	var ps []piece
	cache, _ := reassemble.CacheOf(env)
	if cache != nil {
		if v, ok := cache.Get("plan"); ok {
			ps = v.([]piece)
		}
	}
	if ps == nil {
		if ps, err = plan(inputs, size); err != nil {
			return err
		}
		if cache != nil {
			cache.Put("plan", ps, int64(len(ps))*48)
		}
	}
	first := sort.Search(len(ps), func(i int) bool { return ps[i].off+ps[i].size() > off })
	last := sort.Search(len(ps), func(i int) bool { return ps[i].off >= off+n })
	if first >= last {
		return errors.New("range past the file")
	}
	part := append([]piece(nil), ps[first:last]...)
	// Copied pieces are cut to the range; a block is compressed whole, and its bytes cut.
	if q := &part[len(part)-1]; q.packed == 0 {
		q.from.Len = min(q.from.Len, off+n-q.off)
	}
	if q := &part[0]; q.packed == 0 {
		cut := off - q.off
		q.off, q.from.Off, q.from.Len = off, q.from.Off+cut, q.from.Len-cut
	}
	segs, plain := segments(part)
	return pack(ctx, &window{w, off - part[0].off, n}, part, p.Level, func(ctx context.Context, w io.Writer) error {
		return reassemble.CopySegmentsRange(ctx, inputs, segs, 0, plain, w)
	})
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

// part is len bytes of a batch, compressed to packed bytes if that is not 0.
type part struct {
	len, packed int
	off         int64
}

type batch struct {
	in, out []byte
	parts   []part
	err     error
	done    chan struct{}
}

func (b *batch) pack(level int) {
	in := b.in
	b.out = b.out[:0]
	for _, p := range b.parts {
		if p.packed == 0 {
			b.out = append(b.out, in[:p.len]...)
		} else {
			n := len(b.out)
			b.out = lzo1x.Compress(b.out, in[:p.len], level)
			if got := len(b.out) - n; got != p.packed {
				b.err = fmt.Errorf("the block at %d compresses to %d bytes, it was %d", p.off, got, p.packed)
				return
			}
		}
		in = in[p.len:]
	}
}

var batches = sync.Pool{New: func() any { return new(batch) }}

// pack writes ps to w given what they hold, end to end, by read.
func pack(ctx context.Context, w io.Writer, ps []piece, level int, read func(context.Context, io.Writer) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	workers := runtime.GOMAXPROCS(0)
	jobs := make(chan *batch, 2*workers)
	order := make(chan *batch, 2*workers) // as jobs, for the writer
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for b := range jobs {
				b.pack(level)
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
		k := min(int64(len(p)), pc.from.Len-f.got)
		if pc.packed == 0 {
			k = min(k, batchLen)
		}
		f.b.in = append(f.b.in, p[:k]...)
		p = p[k:]
		f.got += k
		if pc.packed == 0 {
			f.b.parts = append(f.b.parts, part{len: int(k)})
		}
		if f.got == pc.from.Len {
			if pc.packed > 0 {
				f.b.parts = append(f.b.parts, part{int(pc.from.Len), pc.packed, pc.off})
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
