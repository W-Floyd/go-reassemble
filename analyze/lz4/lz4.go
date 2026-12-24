// Package lz4 decomposes LZ4 frames of independent blocks into what they hold, as an lz4@1 of
// it, if a release of the LZ4 library compresses it to the same bytes: which one, and its
// level, is found by trying them.
package lz4

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"runtime"
	"strings"
	"sync/atomic"

	"golang.org/x/sync/errgroup"

	golz4 "github.com/W-Floyd/go-lz4/lz4"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/xxh32"
	op "github.com/W-Floyd/go-reassemble/ops/lz4"
)

var ID = reassemble.OpID{Name: "lz4", Version: 1}

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "encoders tried, and blocks checked, on every core" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	h, err := op.ParseHeader(head)
	return err == nil && int64(h.Len)+4 <= size
}

// block is where a block's bytes are in the frame, without its length and checksum.
type block struct {
	off    int64
	len    int
	stored bool
}

// frame is a frame's layout, as its block lengths give it.
type frame struct {
	ra     io.ReaderAt
	header []byte
	op.Header
	blocks []block
	sum    uint32 // of what it holds, if ContentChecksum
}

func readFrame(ra io.ReaderAt, size int64) (*frame, error) {
	b := make([]byte, min(size, op.MaxHeader))
	if _, err := ra.ReadAt(b, 0); err != nil && err != io.EOF {
		return nil, err
	}
	h, err := op.ParseHeader(b)
	if err != nil {
		return nil, err
	}
	f := &frame{ra: ra, header: b[:h.Len], Header: h}
	sum := func(has bool) int64 {
		if has {
			return 4
		}
		return 0
	}
	var u [4]byte
	for off := int64(h.Len); ; {
		if off+4 > size {
			return nil, io.ErrUnexpectedEOF
		}
		if _, err := ra.ReadAt(u[:], off); err != nil && err != io.EOF {
			return nil, err
		}
		off += 4
		v := binary.LittleEndian.Uint32(u[:])
		if v == 0 {
			if len(f.blocks) == 0 {
				return nil, errors.New("a frame of nothing")
			}
			end := off + sum(h.ContentChecksum)
			if end != size {
				return nil, fmt.Errorf("the frame ends at %d of %d bytes", end, size)
			}
			if h.ContentChecksum {
				if _, err := ra.ReadAt(u[:], off); err != nil && err != io.EOF {
					return nil, err
				}
				f.sum = binary.LittleEndian.Uint32(u[:])
			}
			return f, nil
		}
		n := int(v &^ op.Stored)
		if n > h.BlockSize || int64(n) > size-off {
			return nil, fmt.Errorf("a block of %d bytes at %d", n, off)
		}
		f.blocks = append(f.blocks, block{off, n, v&op.Stored != 0})
		off += int64(n) + sum(h.BlockChecksum)
	}
}

// read gives block i's bytes in the frame, and what they hold.
func (f *frame) read(i int) (packed, plain []byte, err error) {
	b := f.blocks[i]
	packed = make([]byte, b.len, b.len+4)
	if f.BlockChecksum {
		packed = packed[:b.len+4]
	}
	if _, err := f.ra.ReadAt(packed, b.off); err != nil && err != io.EOF {
		return nil, nil, err
	}
	sum := packed[b.len:]
	packed = packed[:b.len:b.len]
	if f.BlockChecksum && binary.LittleEndian.Uint32(sum) != xxh32.Sum(packed) {
		return nil, nil, fmt.Errorf("block %d: bad checksum", i)
	}
	if b.stored {
		plain = packed
	} else if plain, err = golz4.Decompress(nil, packed, f.BlockSize); err != nil {
		return nil, nil, fmt.Errorf("block %d: %w", i, err)
	}
	if i < len(f.blocks)-1 && len(plain) != f.BlockSize || len(plain) == 0 {
		return nil, nil, fmt.Errorf("block %d holds %d bytes", i, len(plain))
	}
	return packed, plain, nil
}

// candidates are the encoders worth trying, one for each set of releases that write the same
// bytes, level 9 first: the program's -9 is what images are mostly made with.
func candidates() []op.Params {
	var out []op.Params
	hc := []int{10904, 116, 128, 124, 125, 10703, 10705, 10800, 10801, 10802, 10803, 11000, 11101}
	level := func(l int) {
		for _, r := range hc {
			if l <= 12 || r < 10705 {
				out = append(out, op.Params{Release: r, Level: l})
			}
		}
	}
	level(9)
	for _, r := range []int{10904, 116, 118, 129, 10703, 11101} {
		for _, m := range []string{"", "le32", "arm64"} {
			out = append(out, op.Params{Release: r, Machine: m})
		}
	}
	for l := 1; l <= 17; l++ {
		if l != 9 {
			level(l)
		}
	}
	return out
}

const (
	// screenLen is how much of a block an encoder is first tried on: over the 64 KiB up to
	// which the fast compressor works otherwise.
	screenLen = 128 << 10
	// samples is how many blocks, spread over the frame, an encoder must match before all are
	// checked.
	samples = 6
)

// screened reports whether e's bytes for the start of a block are how packed starts. Where the
// input ends changes the last sequences, so half of them must be.
func screened(e op.Encoder, packed, plain []byte) bool {
	if len(plain) <= screenLen {
		return bytes.Equal(e.Compress(nil, plain), packed)
	}
	b := e.Compress(nil, plain[:screenLen])
	n := len(b) / 2
	return n <= len(packed) && bytes.Equal(b[:n], packed[:n])
}

var errOther = errors.New("lz4: no known encoder writes it")

// encoder finds what writes f's blocks.
func (f *frame) encoder(ctx context.Context) (op.Params, error) {
	left := candidates()
	var sample []int
	for i, b := range f.blocks {
		if !b.stored {
			sample = append(sample, i)
		}
	}
	if n := len(sample); n > samples {
		for i := range samples {
			sample[i] = sample[i*n/samples]
		}
		sample = sample[:samples]
	}
	narrow := func(ok func(op.Encoder) bool) error {
		keep := make([]bool, len(left))
		g, ctx := errgroup.WithContext(ctx)
		g.SetLimit(runtime.GOMAXPROCS(0))
		for i, p := range left {
			g.Go(func() error {
				e, err := p.Encoder()
				if err != nil {
					return err
				}
				keep[i] = ok(e)
				return ctx.Err()
			})
		}
		if err := g.Wait(); err != nil {
			return err
		}
		n := 0
		for i, p := range left {
			if keep[i] {
				left[n] = p
				n++
			}
		}
		if left = left[:n]; n == 0 {
			return errOther
		}
		return nil
	}
	for _, i := range sample {
		packed, plain, err := f.read(i)
		if err != nil {
			return op.Params{}, err
		}
		if err := narrow(func(e op.Encoder) bool { return screened(e, packed, plain) }); err != nil {
			return op.Params{}, err
		}
		if err := narrow(func(e op.Encoder) bool { return bytes.Equal(e.Compress(nil, plain), packed) }); err != nil {
			return op.Params{}, err
		}
	}
	for _, p := range left {
		ok, err := f.writtenBy(ctx, p)
		if err != nil {
			return op.Params{}, err
		}
		if ok {
			p.Header = hex.EncodeToString(f.header)
			return p, nil
		}
	}
	return op.Params{}, errOther
}

// writtenBy reports whether p gives every block as the frame has it.
func (f *frame) writtenBy(ctx context.Context, p op.Params) (bool, error) {
	e, err := p.Encoder()
	if err != nil {
		return false, err
	}
	var differs atomic.Bool
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(runtime.GOMAXPROCS(0))
	for i, b := range f.blocks {
		if differs.Load() || gctx.Err() != nil {
			break
		}
		g.Go(func() error {
			packed, plain, err := f.read(i)
			if err != nil {
				return err
			}
			got := e.AppendBlock(nil, plain, op.Header{})
			if stored := binary.LittleEndian.Uint32(got)&op.Stored != 0; stored != b.stored || !bytes.Equal(got[4:], packed) {
				differs.Store(true)
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return false, err
	}
	return !differs.Load(), ctx.Err()
}

// checkSum checks what f holds against its checksum, which the op computes: were it wrong,
// that would show only once what f holds is stored.
func (f *frame) checkSum(ctx context.Context) error {
	if !f.ContentChecksum {
		return nil
	}
	h := xxh32.New()
	if _, err := io.Copy(h, &plain{ctx: ctx, f: f}); err != nil {
		return err
	}
	if h.Sum32() != f.sum {
		return errors.New("lz4: bad content checksum")
	}
	return nil
}

// plain reads what the frame holds, in order.
type plain struct {
	ctx context.Context
	f   *frame
	i   int
	b   []byte
}

func (p *plain) Read(b []byte) (int, error) {
	for len(p.b) == 0 {
		if p.i == len(p.f.blocks) {
			return 0, io.EOF
		}
		if err := p.ctx.Err(); err != nil {
			return 0, err
		}
		var err error
		if _, p.b, err = p.f.read(p.i); err != nil {
			return 0, err
		}
		p.i++
	}
	n := copy(b, p.b)
	p.b = p.b[n:]
	return n, nil
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	f, err := readFrame(obj, obj.Size())
	if err != nil {
		return nil, err
	}
	params, err := f.encoder(ctx)
	if err != nil {
		return nil, err
	}
	if err := f.checkSum(ctx); err != nil {
		return nil, err
	}
	name := "content"
	if s, ok := strings.CutSuffix(path.Base(obj.Hint().Path), ".lz4"); ok && s != "" {
		name = s
	}
	in, err := emit.Child(&plain{ctx: ctx, f: f}, reassemble.Hint{Path: name})
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{
		Op:      op.ID,
		Params:  params,
		Inputs:  []reassemble.InputSpec{in},
		Entries: []reassemble.Entry{{Input: 0, Path: name}},
	}, nil
}
