// Package preflate is the preflate@1 op: a raw deflate stream rebuilt byte-exact from its
// plain content and preflate-rs corrections. inputs: [plain, corrections]; params: {}.
// The corrections are framed (see Rebuild), so a stream is rebuilt a chunk at a time.
// preflate@2 (preflate2.go) adds the stream's frame index as a third input, for ranges.
//
// preflate@1 is preflate-rs at the commit pinned in ffi/Cargo.toml, linked statically
// through cgo. Corrections from one preflate-rs version are only promised to rebuild with
// that version, so moving the pin is a new op version. Build the library before Go code
// that imports this package: go generate ./ops/preflate (needs Rust, see ffi/).
package preflate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "preflate", Version: 1}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Estimate: about 70 MB/s of stream rebuilt on 16 cores (the parallel fork, every frame),
// and nothing of a frame comes out until it is done.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 60e6} }

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if string(params) != "{}" {
		return fmt.Errorf("want no params")
	}
	if len(inputs) != 2 {
		return fmt.Errorf("want inputs [plain, corrections], got %d", len(inputs))
	}
	if inputs[0] > MaxPlain(size) {
		return fmt.Errorf("plain content is %d bytes, over %d", inputs[0], MaxPlain(size))
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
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
	// The stream must be exactly size bytes; a longer one is cut off rather than written.
	lw := &limitWriter{w: w, n: size}
	n, err := Rebuild(plain, corr, lw)
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("rebuilt %d bytes, want %d", n, size)
	}
	return nil
}

type limitWriter struct {
	w io.Writer
	n int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.n {
		return 0, fmt.Errorf("rebuilt more than %d bytes", l.n)
	}
	k, err := l.w.Write(p)
	l.n -= int64(k)
	return k, err
}
