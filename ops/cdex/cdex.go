// Package cdex is the cdex@1 op: a VDEX file whose DEX files are compact, made of the DEX files
// they were made from as ART does. inputs: [side, rest, dex...]; params: {"at"}. side is what
// go-dex's Analyze gave, rest the file without its DEX section, which goes in at at, and the DEX
// files are in the package's order.
package cdex

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/W-Floyd/go-dex"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "cdex", Version: 1}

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
	if len(inputs) < 3 {
		return fmt.Errorf("want inputs [side, rest, dex...], got %d", len(inputs))
	}
	if p.At < 0 || p.At > inputs[1] || inputs[1] > size {
		return fmt.Errorf("DEX files at %d of %d other bytes, in %d", p.At, inputs[1], size)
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
	in := make([][]byte, len(inputs))
	for i := range inputs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if in[i], err = readAll(inputs[i]); err != nil {
			return err
		}
	}
	side, rest := in[0], in[1]
	section, err := dex.Rebuild(in[2:], side)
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
