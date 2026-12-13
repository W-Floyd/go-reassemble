// Package deflate decomposes a raw deflate stream, which a container (zip, gzip) emits with
// Hint.Kind "deflate", into its plain content and preflate corrections.
package deflate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
)

var ID = reassemble.OpID{Name: "deflate", Version: 2}

// Kind is the hint containers give raw deflate streams.
const Kind = "deflate"

// maxCorrections is the largest share of the stream the corrections may be. Past it the
// stream is no better stored as its content: preflate does not know its compressor, and
// every read would pay for a rebuild that saves little.
const maxCorrections = 0.25

// minCorrections is corrections always allowed: preflate's are 24 to 38 bytes even for a
// stream that needs none, which would hold every stream under ~150 bytes past the share.
const minCorrections = 64

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(_ []byte, size int64, hint reassemble.Hint) bool {
	return hint.Kind == Kind && size > 0
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	p, corr, err := stream(obj, emit, 0)
	if errors.Is(err, preflate.ErrBlockTooBig) {
		// One block holds more plain text than a frame: the stream goes whole into one frame,
		// held in memory as before streaming, up to preflate.PlainLimit.
		p, corr, err = stream(obj, emit, preflate.PlainLimit)
	}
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

// stream analyzes obj in frames of chunk bytes of plain text (0: preflate.ChunkPlain), and
// stores the plain text as a child as preflate produces it: a stream is never whole in
// memory. Corrections past the share allowed stop it early. A failure stores nothing: the
// child's pipe closes with it.
func stream(obj reassemble.Object, emit reassemble.Emitter, chunk int) (reassemble.InputSpec, []byte, error) {
	pr, pw := io.Pipe()
	var corr []byte
	var n int64
	var aerr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		corr, n, aerr = preflate.Stream(obj, obj.Size(), chunk, pw, max(minCorrections, int(maxCorrections*float64(obj.Size()))))
		pw.CloseWithError(aerr)
	}()
	p, err := emit.Child(pr, reassemble.Hint{Path: obj.Hint().Path})
	pr.CloseWithError(errors.New("deflate: plain text no longer read")) // unblocks Stream if Child gave up
	<-done
	if aerr != nil {
		return p, nil, aerr
	}
	if err != nil {
		return p, nil, err
	}
	if n != obj.Size() {
		return p, nil, fmt.Errorf("the stream ends at %d of %d bytes", n, obj.Size())
	}
	return p, corr, nil
}
