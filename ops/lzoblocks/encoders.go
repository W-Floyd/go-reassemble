package lzoblocks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sync"

	"github.com/W-Floyd/go-lzo"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/blockpack"
)

// Params2 are lzoblocks@2's: the compressors its runs name by index.
type Params2 struct {
	Encoders []Encoder `json:"encoders"`
}

// Encoder is an lzo.Encoder that keeps nothing between blocks, its numbers go-lzo's, which do
// not change.
type Encoder struct {
	Format    lzo.Format  `json:"format,omitempty"`
	Variant   lzo.Variant `json:"variant,omitempty"`
	Level     int         `json:"level,omitempty"`
	Build     lzo.Build   `json:"build,omitempty"`
	Optimized bool        `json:"optimized,omitempty"`
}

// EncoderOf is e, one of lzo.Encoders.
func EncoderOf(e lzo.Encoder) Encoder {
	return Encoder{e.Format, e.Variant, e.Level, e.Build, e.Optimized}
}

func (e Encoder) lzo() lzo.Encoder {
	return lzo.Encoder{Format: e.Format, Variant: e.Variant, Level: e.Level, Build: e.Build, Optimized: e.Optimized}
}

// known are those there are: another panics when used.
var known = sync.OnceValue(lzo.Encoders)

func parse2(params json.RawMessage) (packer2, error) {
	var p Params2
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}
	if len(p.Encoders) > MaxEncoders {
		return nil, fmt.Errorf("%d encoders", len(p.Encoders))
	}
	es := make(packer2, len(p.Encoders))
	for i, e := range p.Encoders {
		if es[i] = e.lzo(); !slices.Contains(known(), es[i]) {
			return nil, fmt.Errorf("no encoder %+v", e)
		}
	}
	return es, nil
}

type packer2 []lzo.Encoder

func (es packer2) Pack(ctx context.Context, dst, plain []byte, how int) ([]byte, error) {
	return es[how].Compress(ctx, dst, plain)
}

func (packer2) Close() {}

func (es packer2) packer() (blockpack.Packer, error) { return es, nil }

// Op2 is lzoblocks@2.
type Op2 struct{}

func (Op2) ID() reassemble.OpID { return ID2 }

// Describe implements reassemble.Describer.
func (Op2) Describe() string {
	return "Filesystem images, their LZO blocks compressed again"
}

// Estimate is @1's: LZO1X-999 is the slowest.
func (Op2) Estimate() reassemble.Speed { return Op{}.Estimate() }

func (Op2) Parallel() string { return Op{}.Parallel() }

func (Op2) RangeCost() string { return Op{}.RangeCost() }

func (Op2) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, err := parse2(params); err != nil {
		return err
	}
	return check(inputs, size, runLen2)
}

func (Op2) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	es, err := parse2(params)
	if err != nil {
		return err
	}
	pl, err := plan(inputs, size, runLen2, len(es))
	if err != nil {
		return err
	}
	return pl.Build(ctx, env, inputs, w, es.packer)
}

// BuildRange is as @1's.
func (Op2) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	es, err := parse2(params)
	if err != nil || n == 0 {
		return err
	}
	pl, err := blockpack.Cached(env, func() (*blockpack.Plan, error) { return plan(inputs, size, runLen2, len(es)) })
	if err != nil {
		return err
	}
	return pl.BuildRange(ctx, inputs, off, n, w, es.packer)
}
