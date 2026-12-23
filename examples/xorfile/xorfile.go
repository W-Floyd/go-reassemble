// Package xorfile is an example of an op and analyzer of a consumer's own: files of "XOR1"
// and their content with every byte XORed with 0x5a.
//
// scripts/build-cli.sh --with github.com/W-Floyd/go-reassemble/examples/xorfile builds a
// command that has them.
package xorfile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// ID names the op, and the analyzer. A consumer's name has a dot in it, which no built-in's
// has, and a version whose output never changes once released.
var ID = reassemble.OpID{Name: "example.com/xorfile", Version: 1}

const magic = "XOR1"

// Register adds the op and its analyzer to r: what build-cli.sh calls of each --with package.
func Register(r *reassemble.Registry) error {
	return errors.Join(r.RegisterOp(Op{}), r.RegisterAnalyzer(Analyzer{}, 400))
}

// flip XORs what it reads.
type flip struct{ r io.Reader }

func (f flip) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	for i := range p[:n] {
		p[i] ^= 0x5a
	}
	return n, err
}

// Op builds the file from its content.
type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Encodes has browsing show the content under the file's name.
func (Op) Encodes() {}

func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 500e6} }

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if string(params) != "{}" || len(inputs) != 1 || inputs[0]+int64(len(magic)) != size {
		return errors.New("want no params and one input, the content")
	}
	return nil
}

func (Op) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, _ int64, w io.Writer) error {
	r, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer r.Close()
	if _, err := io.WriteString(w, magic); err != nil {
		return err
	}
	_, err = io.Copy(w, flip{r})
	return err
}

// Analyzer finds the content. Ingest checks what it proposes by building it.
type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte(magic))
}

func (Analyzer) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	n := int64(len(magic))
	in, err := emit.Child(flip{io.NewSectionReader(obj, n, obj.Size()-n)}, reassemble.Hint{Path: "content"})
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{Op: ID, Params: struct{}{}, Inputs: []reassemble.InputSpec{in}}, nil
}
