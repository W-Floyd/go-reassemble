// Package cdex is the cdex@1 op: a VDEX file whose DEX files are compact, made of the DEX files
// they were made from as ART does. inputs: [side, rest, dex...]; params: {"at"}. side is what
// go-dex's Analyze gave, rest the file without its DEX section, which goes in at at, and the DEX
// files are in the package's order.
//
// cdex@2 is the same for a file of Android 9 to 11 (versions 019 and 021), which has a word before
// each DEX file. No params: rest is what go-dex's SplitVDEX gave, and says where all goes.
package cdex

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/W-Floyd/go-dex"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var (
	ID  = reassemble.OpID{Name: "cdex", Version: 1}
	ID2 = reassemble.OpID{Name: "cdex", Version: 2}
)

// MaxInputs bounds the inputs together, which are held in memory: several times any package's.
const MaxInputs = 1 << 30

type Params struct {
	At int64 `json:"at"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Compact DEX files, made again from the package's"
}

func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 200e6} }

func parse(params json.RawMessage) (Params, error) {
	var p Params
	err := json.Unmarshal(params, &p)
	return p, err
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	if err := checkInputs(inputs); err != nil {
		return err
	}
	if p.At < 0 || p.At > inputs[1] || inputs[1] > size {
		return fmt.Errorf("DEX files at %d of %d other bytes, in %d", p.At, inputs[1], size)
	}
	return nil
}

func checkInputs(inputs []int64) error {
	if len(inputs) < 3 {
		return fmt.Errorf("want inputs [side, rest, dex...], got %d", len(inputs))
	}
	total := int64(0)
	for i, n := range inputs {
		if total += n; n > MaxInputs || total > MaxInputs {
			return fmt.Errorf("inputs to %d are over %d bytes", i, int64(MaxInputs))
		}
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	rest, section, err := rebuild(ctx, inputs)
	if err != nil {
		return err
	}
	if n := int64(len(rest) + len(section)); n != size {
		return fmt.Errorf("%d bytes made, want %d", n, size)
	}
	for _, b := range [][]byte{rest[:p.At], section, rest[p.At:]} {
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	return nil
}

// rebuild makes the DEX section of inputs, and gives the rest of the file.
func rebuild(ctx context.Context, inputs []reassemble.Input) (rest, section []byte, err error) {
	in := make([][]byte, len(inputs))
	for i := range inputs {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if in[i], err = readAll(inputs[i]); err != nil {
			return nil, nil, err
		}
	}
	section, err = dex.Rebuild(in[2:], in[0])
	return in[1], section, err
}

// Op2 is cdex@2.
type Op2 struct{}

type Params2 struct{}

func (Op2) ID() reassemble.OpID { return ID2 }

// Describe implements reassemble.Describer.
func (Op2) Describe() string { return Op{}.Describe() }

func (Op2) Estimate() reassemble.Speed { return Op{}.Estimate() }

func (Op2) Check(params json.RawMessage, inputs []int64, size int64) error {
	if err := json.Unmarshal(params, &Params2{}); err != nil {
		return err
	}
	if err := checkInputs(inputs); err != nil {
		return err
	}
	if inputs[1] > size {
		return fmt.Errorf("%d other bytes, in %d", inputs[1], size)
	}
	return nil
}

func (Op2) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	rest, section, err := rebuild(ctx, inputs)
	if err != nil {
		return err
	}
	b, err := dex.JoinVDEX(rest, section)
	if err != nil {
		return err
	}
	if n := int64(len(b)); n != size {
		return fmt.Errorf("%d bytes made, want %d", n, size)
	}
	_, err = w.Write(b)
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
