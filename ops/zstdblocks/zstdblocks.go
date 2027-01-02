// Package zstdblocks is the zstdblocks@1 op: a file of blocks compressed one by one into zstd
// frames, as mksquashfs writes, from what they hold and everything else. inputs: [residue,
// runs, files...], as zlibblocks@1's. params: {"release", "level"}: each block is compressed as
// ZSTD_compress of that release does (10507 for 1.5.7; go-squashfs and go-zstd here).
package zstdblocks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"

	squashfs "github.com/W-Floyd/go-squashfs"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/blockpack"
	zstdop "github.com/W-Floyd/go-reassemble/ops/zstd"
)

var ID = reassemble.OpID{Name: "zstdblocks", Version: 1}

type Params struct {
	Release int `json:"release"`
	Level   int `json:"level"`
}

func (p Params) check() error {
	// As zstd@1's: one go-zstd comes to know must not be taken for another.
	if !slices.Contains(zstdop.Releases(), p.Release) {
		return fmt.Errorf("release %d", p.Release)
	}
	return p.encoder().Check()
}

func (p Params) encoder() squashfs.Encoder {
	return squashfs.Encoder{Compressor: squashfs.Zstd, Release: p.Release, Level: p.Level}
}

func parse(params json.RawMessage) (Params, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, err
	}
	return p, p.check()
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Filesystem images, their zstd blocks compressed again"
}

// Estimate: 199 MB of 256 KiB blocks at level 19 took 8 s on 16 fast cores.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 20e6} }

func (Op) Parallel() string { return "Build: blocks compressed on every core" }

func (Op) RangeCost() string {
	return "the blocks in it, compressed from just what they hold; runs cached"
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, err := parse(params); err != nil {
		return err
	}
	return blockpack.CheckRuns(inputs, size)
}

type packer struct{ e squashfs.Encoder }

func (p packer) Pack(ctx context.Context, dst, plain []byte, _ int) ([]byte, error) {
	return p.e.Compress(ctx, dst, plain)
}

func (packer) Close() {}

func packers(p Params) func() (blockpack.Packer, error) {
	return func() (blockpack.Packer, error) { return packer{p.encoder()}, nil }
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
