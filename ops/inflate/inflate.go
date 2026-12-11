// Package inflate is the inflate@1 op, the unpack direction: the raw deflate stream at a
// range of its input, decompressed. inputs: [source]; params: {"offset": n, "length": n}.
// Bytes after the stream's final block, within the range, are ignored.
//
// The deflate format fixes what a stream decodes to, so any correct decoder gives the same
// output: this version needs no pinned implementation.
package inflate

import (
	"bufio"
	"compress/flate"
	"context"
	"encoding/json"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "inflate", Version: 1}

type Params struct {
	Offset int64 `json:"offset"`
	Length int64 `json:"length"`
}

type Op struct{}

func (Op) ID() reassemble.OpID        { return ID }
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 300e6} }

func parse(params json.RawMessage, inputs []int64) (Params, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, err
	}
	if len(inputs) != 1 {
		return p, fmt.Errorf("want one input, got %d", len(inputs))
	}
	if p.Offset < 0 || p.Length < 0 || p.Offset > inputs[0] || p.Length > inputs[0]-p.Offset {
		return p, fmt.Errorf("[%d, +%d) is outside the %d-byte input", p.Offset, p.Length, inputs[0])
	}
	return p, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, _ int64) error {
	_, err := parse(params, inputs)
	return err
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := parse(params, []int64{inputs[0].Size()})
	if err != nil {
		return err
	}
	var src io.Reader
	if inputs[0].Stored() {
		ra, err := inputs[0].ReaderAt()
		if err != nil {
			return err
		}
		src = io.NewSectionReader(ra, p.Offset, p.Length)
	} else {
		r, err := inputs[0].Open()
		if err != nil {
			return err
		}
		defer r.Close()
		if _, err := io.CopyN(io.Discard, r, p.Offset); err != nil {
			return err
		}
		src = io.LimitReader(r, p.Length)
	}
	fr := flate.NewReader(bufio.NewReaderSize(src, 1<<16))
	defer fr.Close()
	n, err := io.Copy(w, io.LimitReader(fr, size+1))
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("inflated %d bytes, want %d", n, size)
	}
	return nil
}
