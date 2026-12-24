// Package uimage decomposes U-Boot legacy images (uImage): the 64-byte header, which stays in
// the recipe, and the payload it wraps, a kernel or ramdisk, as a splice@1 of the two.
package uimage

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "uimage", Version: 1}

const (
	magic     = 0x27051956
	headerLen = 64
	// maxTail is how much may follow the payload, which is read at once: a partition's padding.
	maxTail = 16 << 20
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	_, err := payloadLen(head, size)
	return err == nil
}

// payloadLen is the payload's length as h, the header of an image of size bytes, declares it.
func payloadLen(h []byte, size int64) (int64, error) {
	be := binary.BigEndian
	if len(h) < headerLen || be.Uint32(h) != magic {
		return 0, errors.New("bad magic")
	}
	// The header's checksum is taken with its own field zero.
	sum := crc32.ChecksumIEEE(h[:4])
	sum = crc32.Update(sum, crc32.IEEETable, make([]byte, 4))
	sum = crc32.Update(sum, crc32.IEEETable, h[8:headerLen])
	if sum != be.Uint32(h[4:]) {
		return 0, errors.New("bad header checksum")
	}
	n := int64(be.Uint32(h[12:]))
	switch tail := size - headerLen - n; {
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
	h := make([]byte, min(size, headerLen))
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
	in, err := emit.Child(io.NewSectionReader(obj, headerLen, n), hint)
	if err != nil {
		return nil, err
	}
	b.Entry(b.Input(in, 0, n), reassemble.Entry{Path: hint.Path})
	if end := headerLen + n; end < size {
		tail := make([]byte, size-end)
		if _, err := obj.ReadAt(tail, end); err != nil && err != io.EOF {
			return nil, err
		}
		b.Literal(tail)
	}
	return b.Finish(emit)
}
