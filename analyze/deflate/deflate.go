// Package deflate decomposes a raw deflate stream, which a container (zip, gzip) emits with
// Hint.Kind "deflate", into its plain content and preflate corrections.
package deflate

import (
	"bytes"
	"context"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
)

var ID = reassemble.OpID{Name: "deflate", Version: 1}

// Kind is the hint containers give raw deflate streams.
const Kind = "deflate"

// maxCorrections is the largest share of the stream the corrections may be. Past it the
// stream is no better stored as its content: preflate does not know its compressor, and
// every read would pay for a rebuild that saves little.
const maxCorrections = 0.25

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(_ []byte, size int64, hint reassemble.Hint) bool {
	return hint.Kind == Kind && size > 0
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	if obj.Size() > preflate.PlainLimit {
		return nil, fmt.Errorf("stream is %d bytes, over %d", obj.Size(), preflate.PlainLimit)
	}
	data := make([]byte, obj.Size())
	if _, err := obj.ReadAt(data, 0); err != nil && err != io.EOF {
		return nil, err
	}
	plain, corr, n, err := preflate.Analyze(data)
	if err != nil {
		return nil, err
	}
	if n != len(data) {
		return nil, fmt.Errorf("the stream ends at %d of %d bytes", n, len(data))
	}
	if float64(len(corr)) > maxCorrections*float64(len(data)) {
		return nil, fmt.Errorf("corrections are %d bytes for a %d-byte stream", len(corr), len(data))
	}
	p, err := emit.Child(bytes.NewReader(plain), reassemble.Hint{Path: obj.Hint().Path})
	if err != nil {
		return nil, err
	}
	var c reassemble.InputSpec
	if len(corr) <= reassemble.MaxInline {
		c, err = emit.Data(corr)
	} else {
		c, err = emit.Raw(bytes.NewReader(corr))
	}
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{Op: preflate.ID, Params: struct{}{}, Inputs: []reassemble.InputSpec{p, c}}, nil
}
