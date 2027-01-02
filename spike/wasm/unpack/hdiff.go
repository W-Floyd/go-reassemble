package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/spike/wasm/hdiff"
)

// hdiffOp is hdiffpatch@1's Build in Go.
type hdiffOp struct{}

func (hdiffOp) ID() reassemble.OpID                   { return reassemble.OpID{Name: "hdiffpatch", Version: 1} }
func (hdiffOp) Estimate() reassemble.Speed            { return reassemble.Speed{Throughput: 200e6} }
func (hdiffOp) DecodeMemory(base, target int64) int64 { return hdiff.MaxStep }
func (hdiffOp) HoldsBase(bool) bool                   { return false }

func (hdiffOp) Check(params json.RawMessage, inputs []int64, size int64) error {
	if string(params) != "{}" || len(inputs) != 2 {
		return fmt.Errorf("want no params, and inputs [base, patch]")
	}
	return nil
}

func (hdiffOp) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	base, err := inputs[0].ReaderAt()
	if err != nil {
		return err
	}
	p, err := inputs[1].Open()
	if err != nil {
		return err
	}
	defer p.Close()
	bw := bufio.NewWriterSize(w, 1<<18)
	if err := hdiff.Patch(ctx, base, inputs[0].Size(), bufio.NewReaderSize(p, 1<<18), size, bw, hdiff.Limits{}); err != nil {
		return fmt.Errorf("hdiffpatch: %w", err)
	}
	return bw.Flush()
}
