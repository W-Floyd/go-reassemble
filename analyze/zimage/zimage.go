// Package zimage decomposes ARM zImage kernels: the decompressor stub, which stays in the
// recipe, and the gzip stream it carries, which the gzip analyzer decomposes in turn.
package zimage

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "zimage", Version: 1}

const (
	magic = 0x016f2818 // at offset 0x24
	// scanLimit bounds the stub: they run to tens of KB.
	scanLimit = 1 << 20
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= 0x30 && len(head) >= 0x28 && binary.LittleEndian.Uint32(head[0x24:]) == magic
}

// streamAt returns the offset of the first gzip header in b: three magic bytes would also
// match stub code, so the flags, extra flags and OS byte must be ones a compressor writes.
func streamAt(b []byte) int {
	for i := 0; i+10 <= len(b); i++ {
		j := bytes.Index(b[i:], []byte{0x1f, 0x8b, 8})
		if j < 0 || i+j+10 > len(b) {
			return -1
		}
		i += j
		if h := b[i:]; h[3]&0xe0 == 0 && (h[8] == 0 || h[8] == 2 || h[8] == 4) && (h[9] <= 13 || h[9] == 255) {
			return i
		}
	}
	return -1
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	head := make([]byte, min(size, scanLimit))
	if _, err := obj.ReadAt(head, 0); err != nil && err != io.EOF {
		return nil, err
	}
	start := streamAt(head)
	if start < 0 {
		return nil, errors.New("no gzip payload (another compressor)")
	}
	var b splice.Builder
	b.Literal(head[:start])
	// The gzip analyzer finds where the stream ends: what follows is its residue.
	hint := reassemble.Hint{Path: "payload.gz", Synthetic: true}
	in, err := emit.Child(io.NewSectionReader(obj, int64(start), size-int64(start)), hint)
	if err != nil {
		return nil, err
	}
	b.Entry(b.Input(in, 0, size-int64(start)), reassemble.Entry{Path: hint.Path})
	return b.Finish(emit)
}
