//go:build js

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"syscall/js"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// preflateOp is preflate@1's Build (ops/preflate), its preflate-rs a module beside Go's.
type preflateOp struct{}

const (
	plainLimit = 1 << 30
	corrLimit  = 128 << 20
)

func (preflateOp) ID() reassemble.OpID        { return reassemble.OpID{Name: "preflate", Version: 1} }
func (preflateOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 20e6} }

func (preflateOp) Check(params json.RawMessage, inputs []int64, size int64) error {
	if string(params) != "{}" || len(inputs) != 3 {
		return fmt.Errorf("want no params, and inputs [plain, corrections, index]")
	}
	return nil
}

func (preflateOp) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) (err error) {
	defer caught(&err)
	plain, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer plain.Close()
	corr, err := inputs[1].Open()
	if err != nil {
		return err
	}
	defer corr.Close()
	r := js.Global().Get("reassembleNative").Get("preflate").Call("recreator", plainLimit)
	var out []byte
	left := size
	emit := func(v js.Value) error {
		n := v.Length()
		if int64(n) > left {
			return fmt.Errorf("rebuilt more than %d bytes", size)
		}
		if left -= int64(n); cap(out) < n {
			out = make([]byte, n)
		}
		js.CopyBytesToGo(out[:n], v)
		r.Call("drop")
		_, err := w.Write(out[:n])
		return err
	}
	cr := bufio.NewReader(corr)
	var text, c []byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		plen, err := binary.ReadUvarint(cr)
		if err == io.EOF {
			break
		} else if err != nil {
			return err
		}
		clen, err := binary.ReadUvarint(cr)
		if err != nil {
			return err
		}
		if plen > plainLimit || clen > corrLimit {
			return fmt.Errorf("a frame of %d plain and %d correction bytes", plen, clen)
		}
		if text, err = fill(plain, text, int(plen)); err != nil {
			return fmt.Errorf("plain text: %w", err)
		}
		if c, err = fill(cr, c, int(clen)); err != nil {
			return fmt.Errorf("corrections: %w", err)
		}
		in := r.Call("reserve", len(text), len(c))
		js.CopyBytesToJS(in.Index(0), text)
		js.CopyBytesToJS(in.Index(1), c)
		if err := emit(r.Call("feed")); err != nil {
			return err
		}
	}
	if err := emit(r.Call("finish")); err != nil {
		return err
	}
	if left != 0 {
		return fmt.Errorf("rebuilt %d bytes short of %d", left, size)
	}
	return nil
}

func fill(r io.Reader, b []byte, n int) ([]byte, error) {
	if cap(b) < n {
		b = make([]byte, n)
	}
	b = b[:n]
	_, err := io.ReadFull(r, b)
	return b, err
}

// caught makes what JavaScript threw, a module's trap included, an error.
func caught(err *error) {
	if p := recover(); p != nil {
		e, ok := p.(js.Error)
		if !ok {
			panic(p)
		}
		*err = e
	}
}
