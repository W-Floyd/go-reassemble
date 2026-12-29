// Package splice is the splice@1 op: concatenated byte ranges of its inputs, and zeros.
//
// Params: {"segments": [[input, offset, length], ...]}. Each segment is length bytes of
// input from offset; input -1 means length zero bytes (offset 0). Lengths are positive and
// sum to the target's size.
package splice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "splice", Version: 1}

// Zeros is the segment input that stands for zero bytes.
const Zeros = -1

type Segment [3]int64 // input, offset, length

type Params struct {
	Segments []Segment `json:"segments"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Put together from parts: archives, disk images, joined files"
}

func (Op) RangeCost() string {
	return "the inputs' bytes in the range, nothing more"
}

func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 2e9} }

func parse(params json.RawMessage) (Params, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, err
	}
	if p.Segments == nil {
		return p, errors.New("segments missing")
	}
	return p, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	var total int64
	for i, s := range p.Segments {
		in, off, n := s[0], s[1], s[2]
		switch {
		case n <= 0:
			return fmt.Errorf("segment %d: length %d", i, n)
		case in == Zeros:
			if off != 0 {
				return fmt.Errorf("segment %d: zeros at offset %d", i, off)
			}
		case in < 0 || in >= int64(len(inputs)):
			return fmt.Errorf("segment %d: no input %d", i, in)
		case off < 0 || off > inputs[in] || n > inputs[in]-off:
			return fmt.Errorf("segment %d: [%d, +%d) is outside input %d (%d bytes)", i, off, n, in, inputs[in])
		}
		if total += n; total < 0 {
			return errors.New("segments overflow")
		}
	}
	if total != size {
		return fmt.Errorf("segments total %d bytes, target is %d", total, size)
	}
	return nil
}

// Layout is the segments as they are.
func (Op) Layout(params json.RawMessage, _ []reassemble.Input, _ int64) ([]reassemble.Segment, error) {
	p, err := parse(params)
	if err != nil {
		return nil, err
	}
	out := make([]reassemble.Segment, len(p.Segments))
	for i, s := range p.Segments {
		out[i] = reassemble.Segment{Input: s[0], Off: s[1], Len: s[2]}
	}
	return out, nil
}

// Build streams each input built on demand once, keeping aside what segments read again
// behind the stream.
func (o Op) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	segs, err := o.Layout(params, inputs, size)
	if err != nil {
		return err
	}
	return reassemble.CopySegments(ctx, env, inputs, segs, w)
}

// Decode builds a view of the object: the segments say its size.
func (o Op) Decode(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, w io.Writer) ([]byte, error) {
	p, err := parse(params)
	if err != nil {
		return nil, err
	}
	sizes := make([]int64, len(inputs))
	for i, in := range inputs {
		sizes[i] = in.Size()
	}
	var total int64
	for _, s := range p.Segments {
		total += s[2]
	}
	if err := o.Check(params, sizes, total); err != nil {
		return nil, err
	}
	return nil, o.Build(ctx, env, params, inputs, total, w)
}

// BuildRange writes [off, off+n) of the target, reading each piece it overlaps from its
// input's range: the same bytes Build writes there.
func (o Op) BuildRange(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	segs, err := o.Layout(params, inputs, size)
	if err != nil {
		return err
	}
	return reassemble.CopySegmentsRange(ctx, inputs, segs, off, n, w)
}
