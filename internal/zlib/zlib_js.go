//go:build js

package zlib

import (
	"encoding/binary"
	"fmt"
	"sync"
	"syscall/js"
)

// In a browser there is no cgo: the same zlib, built for wasm (spike/wasm/unpack/build.sh), is
// a module beside Go's, reached through the page's reassembleNative.zlib. Only what builds
// recipes is here, not what finds them.

// Params are deflateInit2's, as in zlib.go.
type Params struct {
	Level      int `json:"level"`
	WindowBits int `json:"windowBits"`
	MemLevel   int `json:"memLevel"`
	Strategy   int `json:"strategy"`
}

var native = sync.OnceValue(func() js.Value { return js.Global().Get("reassembleNative").Get("zlib") })

// nativeMu is held from filling the module's buffer to reading its output.
var nativeMu sync.Mutex

type Deflater struct{ s js.Value }

func NewDeflater(p Params) (*Deflater, error) {
	s := native().Call("deflater", p.Level, p.WindowBits, p.MemLevel, p.Strategy)
	if s.Int() == 0 {
		return nil, fmt.Errorf("zlib: settings %+v", p)
	}
	return &Deflater{s}, nil
}

func (d *Deflater) Close() { native().Call("free", d.s) }

func (d *Deflater) Deflate(dst, src []byte) ([]byte, error) {
	dst, _, err := d.DeflateEach(dst, src, []int64{int64(len(src))})
	return dst, err
}

func (d *Deflater) DeflateEach(dst, src []byte, ends []int64) ([]byte, []int64, error) {
	if len(ends) == 0 {
		return dst, nil, nil
	}
	nativeMu.Lock()
	defer nativeMu.Unlock()
	eb := make([]byte, 0, 8*len(ends))
	for _, e := range ends {
		eb = binary.LittleEndian.AppendUint64(eb, uint64(e))
	}
	in := native().Call("reserve", len(src), len(eb))
	js.CopyBytesToJS(in.Index(0), src)
	js.CopyBytesToJS(in.Index(1), eb)
	out := native().Call("each", d.s, len(src), len(ends))
	if out.Type() == js.TypeNumber {
		return dst, nil, fmt.Errorf("zlib: deflate: error %d", out.Int())
	}
	js.CopyBytesToGo(eb, out.Index(1))
	off := len(dst)
	outs := make([]int64, len(ends))
	for i := range outs {
		outs[i] = int64(off) + int64(binary.LittleEndian.Uint64(eb[8*i:]))
	}
	b := out.Index(0)
	dst = append(dst, make([]byte, b.Length())...)
	js.CopyBytesToGo(dst[off:], b)
	return dst, outs, nil
}

// Encoder compresses incrementally.
type Encoder struct {
	s   js.Value
	out []byte
}

func NewEncoder(p Params) (*Encoder, error) {
	d, err := NewDeflater(p)
	if err != nil {
		return nil, err
	}
	return &Encoder{s: d.s}, nil
}

func (e *Encoder) Close() { native().Call("free", e.s) }

// Write compresses p, finishing the stream if finish, and calls emit with the output it
// gives, lent for the call; emit returning false stops it.
func (e *Encoder) Write(p []byte, finish bool, emit func([]byte) bool) error {
	b, err := e.write(p, finish)
	if err == nil && len(b) > 0 {
		emit(b)
	}
	return err
}

func (e *Encoder) write(p []byte, finish bool) ([]byte, error) {
	nativeMu.Lock()
	defer nativeMu.Unlock()
	js.CopyBytesToJS(native().Call("reserve", len(p), 0).Index(0), p)
	out := native().Call("feed", e.s, len(p), finish)
	if out.Type() == js.TypeNumber {
		return nil, fmt.Errorf("zlib: deflate: error %d", out.Int())
	}
	n := out.Length()
	if cap(e.out) < n {
		e.out = make([]byte, n)
	}
	js.CopyBytesToGo(e.out[:n], out)
	return e.out[:n], nil
}
