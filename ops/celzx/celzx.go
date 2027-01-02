// Package celzx is the celzx@1 op: a file or section as a Windows CE ROM has it compressed, 4 KiB at
// a time by LZX, from its plain text, by go-lzx, which writes what the tool that makes ROMs does.
// inputs: [plain]; params: {}.
package celzx

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/W-Floyd/go-lzx/ce"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "celzx", Version: 1}

// MaxSize is the most there can be of text, and of what it is compressed to.
const MaxSize = 1<<24 - 1

type Params struct{}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string { return "Compressed again, as in a Windows CE ROM" }

func (Op) Encodes() {}

func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 3e6} }

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	d := json.NewDecoder(bytes.NewReader(params))
	d.DisallowUnknownFields()
	if err := d.Decode(&Params{}); err != nil {
		return err
	}
	if len(inputs) != 1 {
		return fmt.Errorf("want inputs [plain], got %d", len(inputs))
	}
	if inputs[0] < 1 || inputs[0] > MaxSize || size < 1 || size > MaxSize {
		return fmt.Errorf("%d bytes of %d, each to be at most %d", size, inputs[0], MaxSize)
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	r, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer r.Close()
	plain := make([]byte, inputs[0].Size())
	if _, err := io.ReadFull(r, plain); err != nil {
		return err
	}
	z, err := ce.Compress(ctx, nil, plain)
	if err != nil {
		return err
	}
	if int64(len(z)) != size {
		return fmt.Errorf("compresses to %d bytes, want %d", len(z), size)
	}
	_, err = w.Write(z)
	return err
}
