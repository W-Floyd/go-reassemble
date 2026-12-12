// Package preflate is the preflate@1 op: a raw deflate stream rebuilt byte-exact from its
// plain content and preflate-rs corrections. inputs: [plain, corrections]; params: {}.
//
// preflate@1 is preflate-rs at the commit pinned in ffi/Cargo.toml, linked statically
// through cgo. Corrections from one preflate-rs version are only promised to rebuild with
// that version, so moving the pin is a new op version. Build the library before Go code
// that imports this package: go generate ./ops/preflate (needs Rust, see ffi/).
package preflate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "preflate", Version: 1}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Estimate: about 70 MB/s of stream rebuilt on 16 cores (the parallel fork; 22 MB/s on
// one), and nothing comes out until the whole stream is done.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 60e6} }

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if string(params) != "{}" {
		return fmt.Errorf("want no params")
	}
	if len(inputs) != 2 {
		return fmt.Errorf("want inputs [plain, corrections], got %d", len(inputs))
	}
	if inputs[0] > PlainLimit {
		return fmt.Errorf("plain content is %d bytes, over %d", inputs[0], PlainLimit)
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	plain, err := readAll(inputs[0])
	if err != nil {
		return err
	}
	corr, err := readAll(inputs[1])
	if err != nil {
		return err
	}
	out, err := Recreate(plain, corr)
	if err != nil {
		return err
	}
	if int64(len(out)) != size {
		return fmt.Errorf("rebuilt %d bytes, want %d", len(out), size)
	}
	_, err = w.Write(out)
	return err
}

func readAll(in reassemble.Input) ([]byte, error) {
	r, err := in.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var b bytes.Buffer
	b.Grow(int(in.Size()))
	_, err = io.Copy(&b, r)
	return b.Bytes(), err
}
