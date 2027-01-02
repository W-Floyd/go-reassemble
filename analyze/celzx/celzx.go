// Package celzx decomposes what a Windows CE ROM says is compressed into its plain text, as a
// celzx@1 of it.
package celzx

import (
	"bytes"
	"context"
	"errors"
	"io"

	"github.com/W-Floyd/go-lzx/ce"

	reassemble "github.com/W-Floyd/go-reassemble"
	op "github.com/W-Floyd/go-reassemble/ops/celzx"
)

var ID = reassemble.OpID{Name: "celzx", Version: 1}

// Kind is a ROM's compressed file's or section's: nothing in its own bytes tells it for sure.
const Kind = "celzx"

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(_ []byte, size int64, h reassemble.Hint) bool {
	return h.Kind == Kind && size <= op.MaxSize
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	z := make([]byte, obj.Size())
	if _, err := io.ReadFull(io.NewSectionReader(obj, 0, obj.Size()), z); err != nil {
		return nil, err
	}
	plain, err := ce.Decompress(nil, z, op.MaxSize)
	if err != nil {
		return nil, err
	}
	if len(plain) == 0 {
		return nil, errors.New("celzx: empty")
	}
	if got, err := ce.Compress(ctx, nil, plain); err != nil {
		return nil, err
	} else if !bytes.Equal(got, z) {
		return nil, errors.New("celzx: another encoder's: does not rebuild")
	}
	in, err := emit.Child(bytes.NewReader(plain), reassemble.Hint{Path: obj.Hint().Path})
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{
		Op: op.ID, Params: op.Params{}, Inputs: []reassemble.InputSpec{in},
		Entries:  []reassemble.Entry{{Input: 0, Path: "content"}},
		Verified: true, // above
	}, nil
}
