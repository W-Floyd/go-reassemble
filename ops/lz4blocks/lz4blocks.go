// Package lz4blocks is the lz4blocks@1 op: a file of LZ4 blocks each made to fill a given
// size, as mkfs.erofs writes, from what they hold and everything else. inputs: [residue, runs,
// files...]: residue is every byte no run gives, in order; runs are Runs as EncodeRuns writes
// them, sorted by Off and not overlapping. params: {"release", "machine", "level"}: the LZ4
// library's, as lz4@1 has them.
package lz4blocks

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/blockpack"
	"github.com/W-Floyd/go-reassemble/ops/lz4"
)

var ID = reassemble.OpID{Name: "lz4blocks", Version: 1}

const (
	// MaxBlock is the most a compressed run may be given, Ahead included: it is held in memory.
	MaxBlock = 32 << 20
	// MaxSize is the largest size a block may be made to fill.
	MaxSize = 1 << 20
	// MaxRuns bounds the runs input, in bytes, which Build holds in memory.
	MaxRuns = 1 << 30

	files = 2 // the first input that is a file
)

// Run says the output has, at Off, the Len bytes of input Input from From on: as they are if
// Size is 0, or else compressed to Packed bytes, by the library's function that fills at most
// Size bytes with what it can of its input. That was given the Ahead bytes after them too,
// which it looked at but had no room for.
type Run struct {
	Off          int64
	Input        uint32
	From, Len    int64
	Ahead        int64
	Size, Packed int
}

// EncodeRuns is the runs input. Each run is varints: how far Off is past the end of the run
// before; twice Size, plus one if Input is another than that run's or From not where its Len
// bytes ended; if so, Input, and From; Len; and if Size is not 0, Ahead, and Size less Packed.
func EncodeRuns(runs []Run) []byte {
	var b []byte
	var end, from int64
	input := uint32(0)
	for _, r := range runs {
		b = binary.AppendUvarint(b, uint64(r.Off-end))
		if r.Input == input && r.From == from {
			b = binary.AppendUvarint(b, uint64(r.Size)<<1)
		} else {
			b = binary.AppendUvarint(b, uint64(r.Size)<<1|1)
			b = binary.AppendUvarint(b, uint64(r.Input))
			b = binary.AppendUvarint(b, uint64(r.From))
		}
		b = binary.AppendUvarint(b, uint64(r.Len))
		end = r.Off + r.Len
		if r.Size != 0 {
			b = binary.AppendUvarint(b, uint64(r.Ahead))
			b = binary.AppendUvarint(b, uint64(r.Size-r.Packed))
			end = r.Off + int64(r.Packed)
		}
		input, from = r.Input, r.From+r.Len
	}
	return b
}

// DecodeRuns calls fn with each run of what EncodeRuns gave. Its numbers may be anything but
// negative.
func DecodeRuns(b []byte, fn func(Run) error) error {
	var end, from int64
	input := uint32(0)
	bad := false
	next := func() int64 {
		v, n := binary.Uvarint(b)
		if n <= 0 || v >= 1<<62 {
			bad = true
			return 0
		}
		b = b[n:]
		return int64(v)
	}
	for i := 0; len(b) > 0; i++ {
		r := Run{Off: end + next(), Input: input, From: from}
		size := next()
		if size&1 != 0 {
			in := next()
			r.Input, r.From = uint32(in), next()
			bad = bad || in >= 1<<32
		}
		r.Len = next()
		if size >>= 1; size > MaxSize {
			return fmt.Errorf("run %d fills %d bytes", i, size)
		}
		out := r.Len
		if r.Size = int(size); size != 0 {
			r.Ahead = next()
			short := next()
			if short >= size {
				return fmt.Errorf("run %d fills %d bytes less %d", i, size, short)
			}
			r.Packed = int(size - short)
			out = int64(r.Packed)
		}
		if bad || r.Off < 0 || r.Len > 1<<62-r.From || out > 1<<62-r.Off {
			return fmt.Errorf("run %d is cut short, or of no sense", i)
		}
		if err := fn(r); err != nil {
			return fmt.Errorf("run %d: %w", i, err)
		}
		end, input, from = r.Off+out, r.Input, r.From+r.Len
	}
	return nil
}

type Params = lz4.Library

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Filesystem images, their LZ4 blocks compressed again"
}

// Estimate: HC level 9 on every core of a small machine.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 60e6} }

func (Op) Parallel() string { return "Build: blocks compressed on every core" }

func (Op) RangeCost() string {
	return "the blocks in it, compressed from just what they hold; runs cached"
}

func parse(params json.RawMessage) (lz4.Encoder, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return lz4.Encoder{}, err
	}
	e, err := p.Encoder()
	if err == nil && !e.Fills() {
		err = fmt.Errorf("release %d cannot fill a size at level %d", p.Release, p.Level)
	}
	return e, err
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
	case inputs[1] > MaxRuns:
		return fmt.Errorf("runs of %d bytes", inputs[1])
	}
	return nil // the runs are checked as they are read
}

// plan lays out the output.
func plan(inputs []reassemble.Input, size int64) (*blockpack.Plan, error) {
	r, err := inputs[1].Open()
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		return nil, err
	}
	p := new(blockpack.Plan)
	if err := DecodeRuns(b, func(r Run) error {
		if r.Input < files || int64(r.Input) >= int64(len(inputs)) {
			return fmt.Errorf("no file %d", r.Input)
		}
		has := inputs[r.Input].Size()
		if r.Len == 0 || r.From > has || r.Len > has-r.From || r.Ahead > has-r.From-r.Len {
			return fmt.Errorf("%d bytes and %d at %d of input %d", r.Len, r.Ahead, r.From, r.Input)
		}
		out := r.Len
		if r.Size > 0 {
			if out = int64(r.Packed); r.Len+r.Ahead > MaxBlock {
				return fmt.Errorf("compresses %d bytes", r.Len+r.Ahead)
			}
		}
		if r.Off > size || out > size-r.Off {
			return errors.New("past the file")
		}
		if err := p.Skip(r.Off); err != nil {
			return err
		}
		s := reassemble.Segment{Input: int64(r.Input), Off: r.From, Len: r.Len}
		if r.Size == 0 {
			p.Copy(s)
			return nil
		}
		s.Len += r.Ahead
		p.Block(r.Packed, r.Size, s)
		return nil
	}); err != nil {
		return nil, err
	}
	return p, p.Finish(size, inputs[0].Size())
}

type packer struct{ lz4.Encoder }

func (p packer) Pack(ctx context.Context, dst, plain []byte, size int) ([]byte, error) {
	dst, _, err := p.Fill(ctx, dst, plain, size)
	return dst, err
}

func (packer) Close() {}

func packers(e lz4.Encoder) func() (blockpack.Packer, error) {
	return func() (blockpack.Packer, error) { return packer{e}, nil }
}

func (Op) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	e, err := parse(params)
	if err != nil {
		return err
	}
	pl, err := plan(inputs, size)
	if err != nil {
		return err
	}
	return pl.Build(ctx, env, inputs, w, packers(e))
}

// BuildRange compresses the blocks [off, off+n) overlaps. With a Cache, the runs are read once.
func (Op) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	e, err := parse(params)
	if err != nil || n == 0 {
		return err
	}
	pl, err := blockpack.Cached(env, func() (*blockpack.Plan, error) { return plan(inputs, size) })
	if err != nil {
		return err
	}
	return pl.BuildRange(ctx, inputs, off, n, w, packers(e))
}
