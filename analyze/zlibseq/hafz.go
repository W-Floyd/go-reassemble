// Package zlibseq decomposes files of zlib streams one after another among other bytes into
// the streams' plain text and the rest (ops/zlibseq), which compresses each again: HAFZ files,
// one file compressed a block at a time behind an index of the blocks, into that file, and
// ones a scan finds the streams of.
package zlibseq

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/zlibseq"
)

var HAFZID = reassemble.OpID{Name: "hafz", Version: 1}

// HAFZ is for files of blocks compressed one by one behind an index, little-endian:
//
//	0   "HAFZ"
//	4   u32, 0x2774 where seen
//	8   u64, the plain size
//	16  u16, the number of blocks, low half
//	18  u16, half the plain size of a block
//	20  u16, 1 where seen
//	22  u16, the number of blocks, high half
//	24  8 bytes, zeros where seen
//	32  for each block, u32 a quarter of its stream's offset, u16 the stream's length
//
// then the streams, zeros before each to a multiple of 4 (the first, of 8), to the end.
type HAFZ struct{}

const (
	hafzHeader = 32
	hafzEntry  = 6
	hafzPad    = 8 // more than any gap
)

func (HAFZ) ID() reassemble.OpID { return HAFZID }

func (HAFZ) Parallel() string { return "blocks decompressed, and compressed to compare, on every core" }

type hafz struct {
	blocks, block, plain int64
}

// parseHAFZ reads a header, checked against the file's size: what it says is within it.
func parseHAFZ(b []byte, size int64) (h hafz, err error) {
	if len(b) < hafzHeader || !bytes.HasPrefix(b, []byte("HAFZ")) {
		return h, errors.New("no HAFZ header")
	}
	le := binary.LittleEndian
	h.blocks = int64(le.Uint16(b[16:])) | int64(le.Uint16(b[22:]))<<16
	h.block = 2 * int64(le.Uint16(b[18:]))
	plain := le.Uint64(b[8:])
	switch {
	case h.blocks == 0 || h.block == 0:
		return h, errors.New("no blocks")
	case h.blocks > (size-hafzHeader)/hafzEntry || h.blocks > zlibseq.MaxIndex/hafzEntry:
		return h, fmt.Errorf("%d blocks in %d bytes", h.blocks, size)
	case plain > uint64(h.blocks*h.block) || plain <= uint64((h.blocks-1)*h.block):
		return h, fmt.Errorf("%d bytes in %d blocks of %d", plain, h.blocks, h.block)
	case plain > uint64(maxRatio*size):
		return h, fmt.Errorf("%d bytes inflate to %d", size, plain)
	}
	h.plain = int64(plain)
	return h, nil
}

func (HAFZ) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	_, err := parseHAFZ(head, size)
	return err == nil
}

// hafzName is the plain file's: its extension loses the z the compressed one's gained.
func hafzName(p string) string {
	base := path.Base(p)
	if ext := path.Ext(base); len(ext) > 2 && strings.HasSuffix(strings.ToLower(ext), "z") {
		return base[:len(base)-1]
	}
	return ""
}

func (HAFZ) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	hb := make([]byte, hafzHeader)
	if err := readAt(obj, hb, 0); err != nil {
		return nil, err
	}
	h, err := parseHAFZ(hb, size)
	if err != nil {
		return nil, err
	}
	ib := make([]byte, h.blocks*hafzEntry)
	if err := readAt(obj, ib, hafzHeader); err != nil {
		return nil, err
	}
	spans := make([]span, h.blocks)
	end := int64(hafzHeader + len(ib))
	for i := range spans {
		e := ib[i*hafzEntry:]
		s := span{off: 4 * int64(binary.LittleEndian.Uint32(e)), n: int64(binary.LittleEndian.Uint16(e[4:])), plain: h.block}
		if s.off < end || s.off-end >= hafzPad || s.n > size-s.off {
			return nil, fmt.Errorf("block %d of %d bytes at %d, after %d of %d", i, s.n, s.off, end, size)
		}
		spans[i], end = s, s.off+s.n
	}
	if end != size {
		return nil, fmt.Errorf("the last block ends at %d of %d", end, size)
	}
	spans[len(spans)-1].plain = h.plain - (h.blocks-1)*h.block
	p, err := settingsOf(obj, spans)
	if err != nil {
		return nil, err
	}
	name := hafzName(obj.Hint().Path)
	pr, pw := io.Pipe()
	type result struct {
		index []byte
		err   error
	}
	done := make(chan result, 1)
	go func() {
		index, err := inflateSpans(ctx, obj, spans, p, true, pw)
		pw.CloseWithError(err)
		done <- result{index, err}
	}()
	in, err := emit.ChildAsync(pr, reassemble.Hint{Path: name})()
	pr.CloseWithError(errors.New("zlibseq: plain text no longer read"))
	r := <-done
	if r.err != nil && !errors.Is(r.err, io.ErrClosedPipe) {
		return nil, r.err
	}
	if err != nil {
		return nil, err
	}
	prop, err := propose(ctx, obj, emit, p, in, r.index)
	if err != nil {
		return nil, err
	}
	prop.Entries = []reassemble.Entry{{Input: 0, Path: name}}
	return prop, nil
}
