// Package celzx is the celzx@1 op: a file or section as a Windows CE ROM has it compressed, 4 KiB at
// a time by LZX, from its plain text and a record of what the encoder chose. inputs: [plain,
// record]; params: {}. The record is what internal/celzx's Split gave.
package celzx

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/celzx"
)

var ID = reassemble.OpID{Name: "celzx", Version: 1}

type Params struct{}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string { return "Compressed again, as in a Windows CE ROM" }

func (Op) Encodes() {}

func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 5e6} }

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	d := json.NewDecoder(bytes.NewReader(params))
	d.DisallowUnknownFields()
	if err := d.Decode(&Params{}); err != nil {
		return err
	}
	if len(inputs) != 2 {
		return fmt.Errorf("want inputs [plain, record], got %d", len(inputs))
	}
	if inputs[0] < 1 || inputs[0] > celzx.MaxPlain || inputs[1] > celzx.MaxPlain || size < 1 || size > celzx.MaxPlain {
		return fmt.Errorf("%d bytes of %d and a record of %d, each to be at most %d", size, inputs[0], inputs[1], celzx.MaxPlain)
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	var in [2][]byte
	for i := range in {
		var err error
		if in[i], err = readAll(inputs[i]); err != nil {
			return err
		}
	}
	z, err := celzx.Join(ctx, in[0], in[1])
	if err != nil {
		return err
	}
	if int64(len(z)) != size {
		return fmt.Errorf("compresses to %d bytes, want %d", len(z), size)
	}
	_, err = w.Write(z)
	return err
}

func readAll(in reassemble.Input) ([]byte, error) {
	r, err := in.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b := make([]byte, in.Size())
	_, err = io.ReadFull(r, b)
	return b, err
}
