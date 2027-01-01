// Package aerith decomposes an aerith update container into its 6144-byte
// metadata header and the plain disk image inside it, rebuilt byte-for-byte by
// the aerithwrap@1 op. Named for the device updater that builds and reads it.
//
// A container begins with the magic AA 78 31 18, then a 6144-byte header, then a
// partitioned (MBR) disk image stored in the clear, which the mbr, partition and
// filesystem analyzers take over. The header's slots are each encrypted under a
// per-slot key, but the recipe keeps the header whole, so no key is needed to
// rebuild it; only the image, the bulk of the container, is looked into. The win
// is dedup: the image's files, shared between releases, are stored once.
package aerith

import (
	"context"
	"encoding/hex"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/aerithwrap"
)

var ID = reassemble.OpID{Name: "aerith", Version: 1}

// Image is the name the disk image is listed by: a container gives it none.
const Image = "image.bin"

// magic begins every container.
var magic = []byte{0xAA, 0x78, 0x31, 0x18}

// minImage is the smallest disk image worth claiming: one 512-byte MBR sector.
const minImage = 512

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func hasMagic(head []byte) bool {
	return len(head) >= len(magic) && string(head[:len(magic)]) == string(magic)
}

// Sniff takes a file that begins with the container magic and is long enough to
// hold the header and a minimal disk image.
func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= aerithwrap.HeaderLen+minImage && hasMagic(head)
}

func (Analyzer) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	hdr := make([]byte, aerithwrap.HeaderLen)
	if _, err := obj.ReadAt(hdr, 0); err != nil {
		return nil, err
	}
	if !hasMagic(hdr) {
		return nil, nil
	}
	image := io.NewSectionReader(obj, aerithwrap.HeaderLen, obj.Size()-aerithwrap.HeaderLen)
	in, err := emit.Child(image, reassemble.Hint{Path: Image})
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{
		Op:      aerithwrap.ID,
		Params:  aerithwrap.Params{Header: hex.EncodeToString(hdr)},
		Inputs:  []reassemble.InputSpec{in},
		Entries: []reassemble.Entry{{Input: 0, Path: Image}},
	}, nil
}
