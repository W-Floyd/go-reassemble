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

// Build reads each input in order where segments allow, so an input that is built on
// demand streams; it reads at random only to go backwards, or for stored inputs.
func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, _ int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	type stream struct {
		r   io.ReadCloser
		pos int64
	}
	streams := make([]*stream, len(inputs))
	defer func() {
		for _, s := range streams {
			if s != nil {
				s.r.Close()
			}
		}
	}()
	for _, s := range p.Segments {
		if err := ctx.Err(); err != nil {
			return err
		}
		in, off, n := s[0], s[1], s[2]
		if in == Zeros {
			if err := writeZeros(w, n); err != nil {
				return err
			}
			continue
		}
		input := inputs[in]
		st := streams[in]
		if !input.Stored() && (st == nil || off >= st.pos) {
			if st == nil {
				r, err := input.Open()
				if err != nil {
					return err
				}
				st = &stream{r: r}
				streams[in] = st
			}
			if _, err := io.CopyN(io.Discard, st.r, off-st.pos); err != nil {
				return err
			}
			if _, err := io.CopyN(w, st.r, n); err != nil {
				return err
			}
			st.pos = off + n
			continue
		}
		ra, err := input.ReaderAt()
		if err != nil {
			return err
		}
		if _, err := io.Copy(w, io.NewSectionReader(ra, off, n)); err != nil {
			return err
		}
	}
	return nil
}

var zeros = make([]byte, 64<<10)

func writeZeros(w io.Writer, n int64) error {
	for n > 0 {
		k := min(n, int64(len(zeros)))
		if _, err := w.Write(zeros[:k]); err != nil {
			return err
		}
		n -= k
	}
	return nil
}
