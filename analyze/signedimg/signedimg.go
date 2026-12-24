// Package signedimg decomposes signed boot images: a 512-byte BOOT_IMAGE! header, a 512-byte
// GSHV one with the signature, and the payload they are for, a kernel or RAM disk, as a
// splice@1 of the headers and the payload.
package signedimg

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "signedimg", Version: 1}

const (
	magic     = "BOOT_IMAGE!\x00"
	signature = "GSHV"
	headerLen = 512 // of each; the first says its own at 20
	payloadAt = 2 * headerLen
	// maxTail is how much may follow the payload, which is read at once: padding.
	maxTail = 16 << 20
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	_, err := payloadLen(head, size)
	return err == nil
}

// payloadLen is the payload's length as h, the start of an image of size bytes, declares it.
func payloadLen(h []byte, size int64) (int64, error) {
	le := binary.LittleEndian
	if len(h) < payloadAt || !bytes.HasPrefix(h, []byte(magic)) || !bytes.HasPrefix(h[headerLen:], []byte(signature)) {
		return 0, errors.New("bad magic")
	}
	if n := le.Uint32(h[20:]); n != headerLen {
		return 0, fmt.Errorf("a header of %d bytes", n)
	}
	n := int64(le.Uint32(h[24:]))
	switch tail := size - payloadAt - n; {
	case n == 0:
		return 0, errors.New("no payload")
	case tail < 0:
		return 0, errors.New("payload runs past the end of the image")
	case tail > maxTail:
		return 0, fmt.Errorf("%d bytes after the payload", tail)
	}
	return n, nil
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	h := make([]byte, min(size, payloadAt))
	if _, err := obj.ReadAt(h, 0); err != nil && err != io.EOF {
		return nil, err
	}
	n, err := payloadLen(h, size)
	if err != nil {
		return nil, err
	}
	var b splice.Builder
	b.Literal(h)
	hint := reassemble.Hint{Path: "payload"}
	in, err := emit.Child(io.NewSectionReader(obj, payloadAt, n), hint)
	if err != nil {
		return nil, err
	}
	b.Entry(b.Input(in, 0, n), reassemble.Entry{Path: hint.Path})
	if end := payloadAt + n; end < size {
		tail := make([]byte, size-end)
		if _, err := obj.ReadAt(tail, end); err != nil && err != io.EOF {
			return nil, err
		}
		b.Literal(tail)
	}
	return b.Finish(emit)
}
