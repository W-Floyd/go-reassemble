// Package partclone decomposes partclone images, format 0001, into the filesystem image they
// hold, its unstored blocks zeros, as a partclone@1 of it and the image's head; the
// filesystem's analyzer decomposes it in turn.
package partclone

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	op "github.com/W-Floyd/go-reassemble/ops/partclone"
)

var ID = reassemble.OpID{Name: "partclone", Version: 1}

// checkpoint is the op's, in stored blocks: 4 MiB of 4 KiB blocks between, so a range reads
// at most a byte of 1023 blocks before it.
const checkpoint = 1024

const versionAt, fsAt = 30, 15

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= op.HeadSize && len(head) >= versionAt+4 && bytes.HasPrefix(head, []byte(op.Magic)) &&
		string(head[versionAt:versionAt+4]) == "0001"
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	if size < op.HeadSize {
		return nil, errors.New("too short")
	}
	h := make([]byte, 64)
	if _, err := obj.ReadAt(h, 0); err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(h, []byte(op.Magic)) || string(h[versionAt:versionAt+4]) != "0001" {
		return nil, errors.New("not a format 0001 image")
	}
	bs := int64(int32(binary.LittleEndian.Uint32(h[36:])))
	total := int64(binary.LittleEndian.Uint64(h[48:]))
	if bs <= 0 || bs > 1<<20 || total < 0 || total > size {
		return nil, fmt.Errorf("block size %d, %d blocks", bs, total)
	}
	headLen := op.HeadSize + total + int64(len(op.BitMagic))
	if headLen > size {
		return nil, errors.New("bitmap runs past the end")
	}
	bitmap := make([]byte, total+int64(len(op.BitMagic)))
	if _, err := obj.ReadAt(bitmap, op.HeadSize); err != nil {
		return nil, err
	}
	if string(bitmap[total:]) != op.BitMagic {
		return nil, errors.New("no bitmap magic")
	}
	var used int64
	for _, c := range bitmap[:total] {
		if c == 1 {
			used++
		}
	}
	// An image from a 64-bit partclone of the time may hold 8 bytes a checksum.
	if headLen+used*(bs+4) != size {
		return nil, fmt.Errorf("%d bytes, want %d for %d blocks of %d", size, headLen+used*(bs+4), used, bs)
	}

	// Each block's checksum, from the op's own Checksum, compared with the image's.
	ck := op.NewChecksum(bs)
	r := bufio.NewReaderSize(io.NewSectionReader(obj, headLen, size-headLen), 4<<20)
	var cps []byte
	var crc [4]byte
	state := op.Seed
	for j := range used {
		if j%4096 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		first, err := r.ReadByte()
		if err == nil {
			_, err = r.Discard(int(bs - 1))
		}
		if err == nil {
			_, err = io.ReadFull(r, crc[:])
		}
		if err != nil {
			return nil, err
		}
		state = ck.Next(state, first)
		if got := binary.LittleEndian.Uint32(crc[:]); got != state {
			return nil, fmt.Errorf("block %d's checksum is %08x, want %08x", j, got, state)
		}
		if (j+1)%checkpoint == 0 && j+1 < used {
			cps = append(cps, crc[:]...)
		}
	}

	pieces := make([]reassemble.Piece, 0, used+1)
	j := int64(0)
	for _, c := range bitmap[:total] {
		if c == 1 {
			pieces = append(pieces, reassemble.Piece{Off: headLen + j*(bs+4), Len: bs})
			j++
		} else {
			pieces = append(pieces, reassemble.Piece{Off: -1, Len: bs})
		}
	}
	fs := reassemble.NewPieces(obj, pieces)
	name := strings.ToLower(string(bytes.TrimRight(h[fsAt:fsAt+15], "\x00")))
	fsIn, err := emit.Child(io.NewSectionReader(fs, 0, total*bs), reassemble.Hint{Path: name})
	if err != nil {
		return nil, err
	}
	headIn, err := emit.Raw(io.NewSectionReader(obj, 0, headLen))
	if err != nil {
		return nil, err
	}
	inputs := []reassemble.InputSpec{fsIn, headIn}
	params := op.Params{BlockSize: bs}
	if len(cps) > 0 {
		params.Checkpoint = checkpoint
		var in reassemble.InputSpec
		if len(cps) <= reassemble.MaxInline {
			in, err = emit.Data(cps)
		} else {
			in, err = emit.Raw(bytes.NewReader(cps))
		}
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, in)
	}
	return &reassemble.Proposal{
		Op:      op.ID,
		Params:  params,
		Inputs:  inputs,
		Entries: []reassemble.Entry{{Input: 0, Path: name}},
		// partclone@1 writes the head as read, each stored block from where it was read, and
		// each checksum as the op's Checksum gave it above, equal to the image's.
		Verified: true,
	}, nil
}
