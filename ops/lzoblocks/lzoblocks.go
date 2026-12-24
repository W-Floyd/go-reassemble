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
	"fmt"
	"io"

	"github.com/W-Floyd/go-lzo/lzo1x"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/blockpack"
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
	le := binary.LittleEndian
	p := new(blockpack.Plan)
	for i := 0; len(b) >= runLen; i, b = i+1, b[runLen:] {
		r := Run{int64(le.Uint64(b)), int64(le.Uint64(b[8:])), le.Uint32(b[16:]), le.Uint32(b[20:]), le.Uint32(b[24:])}
		switch {
		case r.Off < 0 || r.Off > size || r.size() > size-r.Off:
			return nil, fmt.Errorf("run %d is past the file", i)
		case r.Len == 0 || r.Packed > 0 && r.Len > MaxBlock:
			return nil, fmt.Errorf("run %d is of %d bytes", i, r.Len)
		case r.Input < files || int64(r.Input) >= int64(len(inputs)):
			return nil, fmt.Errorf("run %d: no file %d", i, r.Input)
		case r.InputOff < 0 || r.InputOff > inputs[r.Input].Size()-int64(r.Len):
			return nil, fmt.Errorf("run %d reads past input %d", i, r.Input)
		}
		if err := p.Skip(r.Off); err != nil {
			return nil, err
		}
		if from := (reassemble.Segment{Input: int64(r.Input), Off: r.InputOff, Len: int64(r.Len)}); r.Packed > 0 {
			p.Block(int(r.Packed), from)
		} else {
			p.Copy(from)
		}
	}
	return p, p.Finish(size, inputs[0].Size())
}

// packer is a level of LZO1X-999.
type packer int

func (l packer) Pack(dst, plain []byte) ([]byte, error) {
	return lzo1x.Compress(dst, plain, int(l)), nil
}

func (packer) Close() {}

func (p Params) packer() (blockpack.Packer, error) { return packer(p.Level), nil }

func (Op) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	pl, err := plan(inputs, size)
	if err != nil {
		return err
	}
	return pl.Build(ctx, env, inputs, w, p.packer)
}

// BuildRange compresses the blocks [off, off+n) overlaps. With a Cache, the runs are read once.
func (Op) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil || n == 0 {
		return err
	}
	pl, err := blockpack.Cached(env, func() (*blockpack.Plan, error) { return plan(inputs, size) })
	if err != nil {
		return err
	}
	return pl.BuildRange(ctx, inputs, off, n, w, p.packer)
}
