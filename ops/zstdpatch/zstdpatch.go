// Package zstdpatch is the zstd-patch@1 op: inputs [base, delta]; the output is delta
// decoded as a zstd frame with base as its raw-content dictionary, which is what
// `zstd -d --patch-from=base` does.
//
// Params: {"window_log": n}, the largest window the delta may use, 10 to 41.
package zstdpatch

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/bits"
	"runtime"
	"sync"

	"github.com/klauspost/compress/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "zstd-patch", Version: 1}

// MaxBase is the largest base a raw zstd dictionary can be.
const MaxBase = 2 << 30

type Params struct {
	WindowLog int `json:"window_log"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

func (Op) Estimate() reassemble.Speed {
	return reassemble.Speed{Throughput: 500e6}
}

func parse(params json.RawMessage) (Params, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, err
	}
	if p.WindowLog < 10 || p.WindowLog > 41 {
		return p, fmt.Errorf("window_log %d is outside 10 to 41", p.WindowLog)
	}
	return p, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, err := parse(params); err != nil {
		return err
	}
	if len(inputs) != 2 {
		return fmt.Errorf("want inputs [base, delta], got %d", len(inputs))
	}
	if inputs[0] > MaxBase {
		return fmt.Errorf("base is %d bytes, over %d", inputs[0], MaxBase)
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	base, err := readAll(inputs[0])
	if err != nil {
		return err
	}
	delta, err := inputs[1].Open()
	if err != nil {
		return err
	}
	defer delta.Close()
	d, err := zstd.NewReader(bufio.NewReaderSize(delta, 1<<20),
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(1<<p.WindowLog),
		zstd.WithDecoderDictRaw(0, base))
	if err != nil {
		return err
	}
	defer d.Close()
	n, err := io.Copy(w, io.LimitReader(d, size+1)) // a delta cannot make more than size bytes
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("decoded %d bytes, want %d", n, size)
	}
	return nil
}

func readAll(in reassemble.Input) ([]byte, error) {
	r, err := in.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var b bytes.Buffer
	b.Grow(int(in.Size()))
	if _, err := io.Copy(&b, r); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Encode makes a delta that turns base into target, in process. The encoder's window stops
// at 512 MiB; for larger inputs make the delta with the zstd CLI (--patch-from, --long),
// which zstd-patch@1 decodes all the same. It returns the params to record with the delta.
func Encode(base, target []byte) ([]byte, Params, error) {
	need := max(len(base)+len(target), zstd.MinWindowSize)
	if need > zstd.MaxWindowSize {
		return nil, Params{}, fmt.Errorf("zstdpatch: %d bytes of base and target exceed the in-process window", need)
	}
	wl := bits.Len(uint(need - 1))
	if base == nil && need < smallInput {
		e, err := plainEncoder(wl)
		if err != nil {
			return nil, Params{}, err
		}
		return encodeAll(e, target), Params{WindowLog: wl}, nil
	}
	// A base is an encoder's dictionary, fixed when it is made: one encoder a delta.
	opts := []zstd.EOption{zstd.WithEncoderLevel(levelFor(need)), zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(1 << wl)}
	if base != nil {
		opts = append(opts, zstd.WithEncoderDictRaw(0, base))
	}
	e, err := zstd.NewWriter(nil, opts...)
	if err != nil {
		return nil, Params{}, err
	}
	defer e.Close()
	return encodeAll(e, target), Params{WindowLog: wl}, nil
}

// encodeAll encodes into room for target stored raw: appending a large output in steps
// left a trail of copies, up to twice EncodeMemory's measure. One much smaller than its
// room is copied out, so as not to hold it.
func encodeAll(e *zstd.Encoder, target []byte) []byte {
	out := e.EncodeAll(target, make([]byte, 0, len(target)+len(target)>>7+1<<10))
	if len(out) < cap(out)/2 {
		out = bytes.Clone(out)
	}
	return out
}

// smallInput is the size under which base and target are encoded a level down: the best
// level's match tables (34 MB, and as much again for a dictionary) are built for every
// delta, and cost far more than a small file's encode.
const smallInput = 1 << 20

func levelFor(n int) zstd.EncoderLevel {
	if n < smallInput {
		return zstd.SpeedBetterCompression
	}
	return zstd.SpeedBestCompression
}

// plainEncoders are encoders without a dictionary for small inputs, by window: a small
// target's size alone, measured beside every delta, needs no encoder of its own. Only small
// ones: an encoder keeps a window-sized history for each call it has run at once.
var plainEncoders sync.Map // window log -> *zstd.Encoder

func plainEncoder(wl int) (*zstd.Encoder, error) {
	if e, ok := plainEncoders.Load(wl); ok {
		return e.(*zstd.Encoder), nil
	}
	e, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(levelFor(0)), zstd.WithWindowSize(1<<wl),
		zstd.WithEncoderConcurrency(runtime.GOMAXPROCS(0)))
	if err != nil {
		return nil, err
	}
	if prev, loaded := plainEncoders.LoadOrStore(wl, e); loaded {
		e.Close()
		return prev.(*zstd.Encoder), nil
	}
	return e, nil
}

// Differ makes zstd-patch@1 deltas for the archive's delta search. hdiffpatch@1's made
// smaller deltas of every real pair measured; this one stays for tests and comparisons.
type Differ struct{}

func (Differ) Op() reassemble.OpID { return ID }

func (Differ) Diff(base, target []byte) ([]byte, any, error) {
	delta, p, err := Encode(base, target)
	return delta, p, err
}

// EncodeMemory is about what Diff holds beyond base and target, fitted to the peak live
// heap of whole delta searches (0.25 to 256 MiB, text and random): a history of two windows
// (one its own copy of the base), match tables, the output, and as much again in buffers
// just freed and not yet swept.
func (Differ) EncodeMemory(base, target int64) int64 {
	need := max(base+target, zstd.MinWindowSize)
	tables := int64(104 << 20)
	if need < smallInput {
		tables = 12 << 20
	}
	return 2<<bits.Len64(uint64(need-1)) + tables + 2*target
}

// DecodeMemory is about what Build holds beyond the base: a history as long as the
// output, and buffers.
func (Op) DecodeMemory(base, target int64) int64 { return target + 4<<20 }

// HoldsBase is true: a raw zstd dictionary is held whole.
func (Op) HoldsBase() bool { return true }
