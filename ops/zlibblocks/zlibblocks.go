// Package zlibblocks is the zlibblocks@1 op: a file of blocks compressed one by one into zlib
// streams, as mksquashfs writes, from what they hold and everything else. inputs: [residue,
// runs, files...]: residue is every byte no run gives, in order; runs are Runs as EncodeRuns
// writes them, sorted by Off and not overlapping. params: {"level", "windowBits", "memLevel",
// "strategy"}, as deflateInit2 takes them, of the pinned zlib (internal/zlib).
package zlibblocks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/blockpack"
	"github.com/W-Floyd/go-reassemble/internal/zlib"
)

var ID = reassemble.OpID{Name: "zlibblocks", Version: 1}

// MaxBlock is the most a compressed run may hold, and MaxRuns bounds the runs input, in bytes.
const (
	MaxBlock = blockpack.MaxBlock
	MaxRuns  = blockpack.MaxRuns
)

type (
	Source = blockpack.Source
	Run    = blockpack.Run
)

// EncodeRuns is the runs input.
func EncodeRuns(runs []Run) []byte { return blockpack.EncodeRuns(runs) }

type Params = zlib.Params

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Filesystem images, their zlib blocks compressed again"
}

// Estimate: level 9 on every core; 16 fast ones gave 68 MB/s.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 40e6} }

func (Op) Parallel() string { return "Build: blocks compressed on every core" }

func (Op) RangeCost() string {
	return "the blocks in it, compressed from just what they hold; runs cached"
}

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
	return blockpack.CheckRuns(inputs, size)
}

type packer struct{ d *zlib.Deflater }

func (p packer) Pack(ctx context.Context, dst, plain []byte, _ int) ([]byte, error) {
	return p.d.Deflate(ctx, dst, plain)
}

func (p packer) Close() { p.d.Close() }

func packers(p Params) func() (blockpack.Packer, error) {
	return func() (blockpack.Packer, error) {
		d, err := zlib.NewDeflater(p)
		return packer{d}, err
	}
}

func (Op) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	pl, err := blockpack.ReadRuns(inputs, size)
	if err != nil {
		return err
	}
	return pl.Build(ctx, env, inputs, w, packers(p))
}

// BuildRange compresses the blocks [off, off+n) overlaps. With a Cache, the runs are read once.
func (Op) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil || n == 0 {
		return err
	}
	pl, err := blockpack.Cached(env, func() (*blockpack.Plan, error) { return blockpack.ReadRuns(inputs, size) })
	if err != nil {
		return err
	}
	return pl.BuildRange(ctx, inputs, off, n, w, packers(p))
}
