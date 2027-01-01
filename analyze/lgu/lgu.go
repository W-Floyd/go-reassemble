// Package lgu decomposes an LGU0/ULC2 update container into its 1024-byte header
// and the plain archive inside it, rebuilt byte-for-byte by the lguxor@1 op.
//
// A container is a 1024-byte header, then the payload XOR'd with a 1024-byte
// repeating pad; the payload is an ordinary (password-protected) zip, which the
// zip and zipcrypto analyzers take over once it is de-XOR'd. The win is dedup:
// the many containers that share an archive, and the files shared between
// archives, are stored once.
//
// Each variant's pad is a fixed, generated constant, so this needs no supplied
// key: the ULC2 pad is the CRC-32/IEEE table big-endian; the LGU0 pad is 1024
// draws of a linear congruential generator (the Microsoft C runtime's rand,
// state = state*214013 + 2531011, byte = (state>>16)&0x7fff % 255) from a fixed
// seed, its first four bytes replaced so the payload's "PK\x03\x04" shows as the
// "Rar!" marker a container begins with.
package lgu

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/lguxor"
)

var ID = reassemble.OpID{Name: "lgu", Version: 2} // 2 lists the archive

// Payload is the name the archive is listed by: a container gives it none.
const Payload = "payload.zip"

// minPayload is the smallest zip (an empty one: end-of-central-directory alone),
// below which a 1024-byte header plus payload is not a container worth claiming.
const minPayload = 22

// pads is each container magic's XOR pad, generated once.
var pads = map[string][]byte{"LGU0": lgu0Pad(), "ULC2": ulc2Pad()}

// ulc2Pad is the CRC-32/IEEE table, 256 entries big-endian.
func ulc2Pad() []byte {
	t := crc32.MakeTable(crc32.IEEE)
	pad := make([]byte, lguxor.PadLen)
	for i := 0; i < 256; i++ {
		binary.BigEndian.PutUint32(pad[i*4:], t[i])
	}
	return pad
}

// lgu0Pad is 1024 bytes of the Microsoft C rand LCG from a fixed seed, mod 255,
// with the first four set to "Rar!" ^ "PK\x03\x04" so a payload begins "Rar!".
func lgu0Pad() []byte {
	pad := make([]byte, lguxor.PadLen)
	state := uint32(1271806733)
	for i := range pad {
		state = state*214013 + 2531011
		pad[i] = byte((state >> 16 & 0x7fff) % 255)
	}
	copy(pad, []byte{0x02, 0x2a, 0x71, 0x25})
	return pad
}

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func magic(head []byte) string {
	if len(head) < 4 {
		return ""
	}
	if m := string(head[:4]); pads[m] != nil {
		return m
	}
	return ""
}

// Sniff takes a file that begins with a known container magic and is long enough
// to hold the header and a minimal zip.
func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= lguxor.HeaderLen+minPayload && magic(head) != ""
}

func (Analyzer) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	hdr := make([]byte, lguxor.HeaderLen)
	if _, err := obj.ReadAt(hdr, 0); err != nil {
		return nil, err
	}
	m := magic(hdr)
	if m == "" {
		return nil, nil
	}
	pad := pads[m]
	payload := &xorReader{r: io.NewSectionReader(obj, lguxor.HeaderLen, obj.Size()-lguxor.HeaderLen), pad: pad}
	in, err := emit.Child(payload, reassemble.Hint{Path: Payload})
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{
		Op:      lguxor.ID,
		Params:  lguxor.Params{Header: hex.EncodeToString(hdr), Pad: hex.EncodeToString(pad)},
		Inputs:  []reassemble.InputSpec{in},
		Entries: []reassemble.Entry{{Input: 0, Path: Payload}},
	}, nil
}

// xorReader is r with each byte XOR'd against the repeating pad, from pad phase
// 0 at r's start: the plain payload read out of a container.
type xorReader struct {
	r   io.Reader
	pad []byte
	j   int // pad phase
}

func (x *xorReader) Read(p []byte) (int, error) {
	n, err := x.r.Read(p)
	for i := 0; i < n; i++ {
		p[i] ^= x.pad[x.j]
		if x.j++; x.j == len(x.pad) {
			x.j = 0
		}
	}
	return n, err
}
