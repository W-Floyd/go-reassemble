// Package celzx decomposes what a Windows CE ROM says is compressed into its plain text and a record
// of the encoder's choices, as a celzx@1 of the two.
package celzx

import (
	"bytes"
	"context"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/celzx"
	op "github.com/W-Floyd/go-reassemble/ops/celzx"
)

var ID = reassemble.OpID{Name: "celzx", Version: 1}

// Kind is a ROM's compressed file's or section's: nothing in its own bytes tells it for sure.
const Kind = "celzx"

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(_ []byte, size int64, h reassemble.Hint) bool {
	return h.Kind == Kind && size <= celzx.MaxPlain
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	z := make([]byte, obj.Size())
	if _, err := io.ReadFull(io.NewSectionReader(obj, 0, obj.Size()), z); err != nil {
		return nil, err
	}
	plain, record, err := celzx.Split(ctx, z)
	if err != nil {
		return nil, err
	}
	in, err := emit.Child(bytes.NewReader(plain), reassemble.Hint{Path: obj.Hint().Path})
	if err != nil {
		return nil, err
	}
	var rec reassemble.InputSpec
	if len(record) <= reassemble.MaxInline {
		rec, err = emit.Data(record)
	} else {
		rec, err = emit.Raw(bytes.NewReader(record))
	}
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{
		Op: op.ID, Params: op.Params{}, Inputs: []reassemble.InputSpec{in, rec},
		Entries:  []reassemble.Entry{{Input: 0, Path: "content"}},
		Verified: true, // by Split
	}, nil
}
