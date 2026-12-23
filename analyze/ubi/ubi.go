// Package ubi decomposes UBI images (what ubinize writes, or a dump of NAND flash without its
// spare areas) into their volumes, each its logical eraseblocks in order, as a splice@1 of
// their ranges and the image's own headers, layout volume and free blocks; a volume's analyzer
// decomposes it in turn.
package ubi

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "ubi", Version: 1}

const (
	headerLen    = 64
	layoutVolume = 0x7fffefff
	recordLen    = 172
	maxVolumes   = 128
	static       = 2 // a volume's type; 1 is dynamic

	minBlock = 16 << 10
	maxBlock = 16 << 20
	// alignment is the least a block's size is a multiple of, NOR flash's too.
	alignment = 512
	// maxTail bounds what may follow the last block.
	maxTail = 1 << 20
	// maxLiteral bounds what is held in memory of blocks of no volume, erased ones aside.
	maxLiteral = 256 << 20
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	if len(head) < headerLen || size < 2*minBlock {
		return false
	}
	_, err := parseEC(head)
	return err == nil
}

// ec is an erase counter header, at the start of each physical eraseblock: where its volume
// header and data are, and the image it was written with.
type ec struct {
	vid, data int64
	image     uint32
}

func parseEC(b []byte) (ec, error) {
	be := binary.BigEndian
	h := ec{int64(be.Uint32(b[16:])), int64(be.Uint32(b[20:])), be.Uint32(b[24:])}
	switch {
	case string(b[:4]) != "UBI#" || b[4] != 1 || !sound(b[:headerLen]):
		return h, errors.New("no erase counter header")
	case h.vid < headerLen || h.data < h.vid+headerLen || h.data > maxBlock/2:
		return h, fmt.Errorf("headers and data at %d and %d", h.vid, h.data)
	}
	return h, nil
}

// checksum is UBI's: CRC-32 without the final inversion.
func checksum(b []byte) uint32 { return ^crc32.ChecksumIEEE(b) }

// sound reports whether the last 4 bytes of b are the checksum of the rest.
func sound(b []byte) bool {
	n := len(b) - 4
	return checksum(b[:n]) == binary.BigEndian.Uint32(b[n:])
}

// blockSize finds the size of a physical eraseblock, which no header has: the least between
// two of the image's erase counter headers, as bad blocks have none.
func blockSize(ctx context.Context, obj io.ReaderAt, size int64, first ec) (int64, error) {
	buf := make([]byte, 1<<20)
	last, least := int64(0), int64(0)
	for at := int64(0); at < min(size, 4*maxBlock); at += int64(len(buf)) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		n, err := obj.ReadAt(buf, at)
		if err != nil && err != io.EOF {
			return 0, err
		}
		for i := 0; i+headerLen <= n; i += alignment {
			if off := at + int64(i); off-last >= max(minBlock, first.data+1) {
				if h, err := parseEC(buf[i:]); err == nil && h == first {
					if least == 0 || off-last < least {
						least = off - last
					}
					last = off
				}
			}
		}
	}
	if least == 0 || least > maxBlock {
		return 0, errors.New("no second eraseblock")
	}
	return least, nil
}

// block is a physical eraseblock that holds one of a volume.
type block struct {
	at     int64 // in the image, of its data
	lnum   uint32
	seq    uint64
	static bool
	copied bool // moved here: only good if its data's checksum is
	n, pad int64
	crc    uint32
}

type volume struct {
	name   string
	blocks map[uint32]block
	size   int64
	child  func() (reassemble.InputSpec, error)
	in     reassemble.InputSpec
}

// place is where a block's data is in its volume.
type place struct {
	vol    *volume
	off, n int64
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	buf := make([]byte, headerLen)
	if _, err := obj.ReadAt(buf, 0); err != nil {
		return nil, err
	}
	first, err := parseEC(buf)
	if err != nil {
		return nil, err
	}
	peb, err := blockSize(ctx, obj, size, first)
	if err != nil {
		return nil, err
	}
	end := size / peb * peb
	if size-end > maxTail {
		return nil, fmt.Errorf("%d bytes after the last eraseblock", size-end)
	}
	if size-end >= headerLen {
		if _, err := obj.ReadAt(buf, end); err != nil && err != io.EOF {
			return nil, err
		}
		if _, err := parseEC(buf); err == nil {
			return nil, errors.New("its last eraseblock is cut short")
		}
	}

	vols, err := volumes(ctx, obj, first, peb, end)
	if err != nil {
		return nil, err
	}
	at := map[int64]place{} // by eraseblock
	ids := make([]uint32, 0, len(vols))
	held := int64(0)
	for id, v := range vols {
		ids = append(ids, id)
		held += int64(len(v.blocks))
	}
	if held == 0 {
		return nil, errors.New("no volume holds anything")
	}
	if n := (end/peb - held) * peb; n > maxLiteral {
		if n, err = unerased(ctx, obj, vols, first, peb, end); err != nil {
			return nil, err
		} else if n > maxLiteral {
			return nil, fmt.Errorf("%d bytes of eraseblocks of no volume", n)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		v := vols[id]
		if len(v.blocks) == 0 {
			continue
		}
		pieces, err := v.lay(first, peb, size, at)
		if err != nil {
			return nil, fmt.Errorf("volume %s: %w", v.name, err)
		}
		if v.size == 0 {
			continue
		}
		var of io.ReaderAt = obj // as it is, the child is known to hold its bytes (Pieces)
		if slices.ContainsFunc(pieces, func(p reassemble.Piece) bool { return p.Off >= erased }) {
			of = withErased{obj}
		}
		v.child = emit.ChildAsync(io.NewSectionReader(reassemble.NewPieces(of, pieces), 0, v.size), reassemble.Hint{Path: v.name})
	}
	var b splice.Builder
	for _, id := range ids {
		v := vols[id]
		if v.child == nil {
			b.Empty(v.name, "")
			continue
		}
		if v.in, err = v.child(); err != nil {
			return nil, err
		}
		b.Entry(b.Input(v.in, 0, 0), reassemble.Entry{Path: v.name})
	}

	// What no volume holds: to the end of an eraseblock, 0xff once erased, from one object.
	var ff *reassemble.InputSpec
	p := make([]byte, peb)
	literal := func(from, to int64) error {
		p := p[:to-from]
		if _, err := obj.ReadAt(p, from); err != nil && err != io.EOF {
			return err
		}
		n := written(p)
		if len(p)-n < alignment*8 {
			n = len(p)
		}
		b.Literal(p[:n])
		if n == len(p) {
			return nil
		}
		if ff == nil {
			in, err := emit.Raw(bytes.NewReader(bytes.Repeat([]byte{0xff}, int(peb))))
			if err != nil {
				return err
			}
			ff = &in
		}
		b.Input(*ff, 0, int64(len(p)-n))
		return nil
	}
	for off := int64(0); off < end; off += peb {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pl, ok := at[off]
		if !ok || pl.n == 0 {
			if err := literal(off, off+peb); err != nil {
				return nil, err
			}
			continue
		}
		if err := literal(off, off+first.data); err != nil {
			return nil, err
		}
		b.Input(pl.vol.in, pl.off, pl.n)
		if err := literal(off+first.data+pl.n, off+peb); err != nil {
			return nil, err
		}
	}
	for off := end; off < size; off += peb {
		if err := literal(off, min(off+peb, size)); err != nil {
			return nil, err
		}
	}
	return b.Finish(emit)
}

// volumes are those the layout volume names, with their eraseblocks: of one written twice,
// the later.
func volumes(ctx context.Context, obj io.ReaderAt, first ec, peb, end int64) (map[uint32]*volume, error) {
	be := binary.BigEndian
	found := map[uint32]map[uint32]block{}
	buf := make([]byte, headerLen)
	for off := int64(0); off < end; off += peb {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := obj.ReadAt(buf, off); err != nil {
			return nil, err
		}
		if h, err := parseEC(buf); err != nil || h.vid != first.vid || h.data != first.data {
			continue
		}
		if _, err := obj.ReadAt(buf, off+first.vid); err != nil {
			return nil, err
		}
		if string(buf[:4]) != "UBI!" || buf[4] != 1 || !sound(buf) {
			continue
		}
		id := be.Uint32(buf[8:])
		b := block{at: off + first.data, lnum: be.Uint32(buf[12:]), seq: be.Uint64(buf[40:]), static: buf[5] == static, copied: buf[6] != 0,
			n: int64(be.Uint32(buf[20:])), pad: int64(be.Uint32(buf[28:])), crc: be.Uint32(buf[32:])}
		if room := peb - first.data; b.pad >= room || b.n > room-b.pad {
			continue
		}
		if b.copied {
			p := make([]byte, b.n)
			if _, err := obj.ReadAt(p, b.at); err != nil && err != io.EOF {
				return nil, err
			}
			if checksum(p) != b.crc {
				continue // interrupted: the one it was copied from is good
			}
		}
		if found[id] == nil {
			found[id] = map[uint32]block{}
		}
		if old, ok := found[id][b.lnum]; !ok || b.seq > old.seq {
			found[id][b.lnum] = b
		}
	}
	vols := map[uint32]*volume{}
	names := map[string]bool{}
	table := make([]byte, recordLen*maxVolumes)
	for lnum := range uint32(2) { // two copies of one table
		l, ok := found[layoutVolume][lnum]
		if !ok || peb-first.data < recordLen {
			continue
		}
		table := table[:min(int64(len(table)), (peb-first.data)/recordLen*recordLen)]
		if _, err := obj.ReadAt(table, l.at); err != nil {
			return nil, err
		}
		for id := range uint32(len(table) / recordLen) {
			r := table[id*recordLen:][:recordLen]
			reserved, n := be.Uint32(r), int(be.Uint16(r[14:]))
			if vols[id] != nil || reserved == 0 || n > 127 || !sound(r) {
				continue
			}
			v := &volume{name: string(r[16:][:n]), blocks: found[id]}
			if v.name == "" || v.name == "." || v.name == ".." || strings.ContainsAny(v.name, "/\x00") || names[v.name] {
				v.name = fmt.Sprintf("volume %d", id)
			}
			names[v.name] = true
			for lnum := range v.blocks {
				if lnum >= reserved {
					delete(v.blocks, lnum)
				}
			}
			vols[id] = v
		}
	}
	if len(vols) == 0 {
		return nil, errors.New("no volume table")
	}
	return vols, nil
}

// lay makes v's pieces of the image, and notes at each eraseblock its place in v. v ends with
// its last eraseblock written, not at the size reserved for it: the image has no more.
func (v *volume) lay(first ec, peb, size int64, at map[int64]place) ([]reassemble.Piece, error) {
	bs := make([]block, 0, len(v.blocks))
	for _, b := range v.blocks {
		bs = append(bs, b)
	}
	slices.SortFunc(bs, func(a, b block) int { return cmp.Compare(a.lnum, b.lnum) })
	leb := peb - first.data - bs[0].pad
	// A static volume says how much of each eraseblock is its data: all of all but the last.
	exact := !slices.ContainsFunc(bs, func(b block) bool { return !b.static || b.pad != bs[0].pad })
	for i, b := range bs {
		if int(b.lnum) != i || i < len(bs)-1 && b.n != leb {
			exact = false
		}
	}
	var pieces []reassemble.Piece
	next := int64(0)
	for _, b := range bs {
		pl := place{v, int64(b.lnum) * leb, leb}
		if exact {
			pl.n = b.n
		}
		if gap := pl.off - next; gap > 0 {
			pieces = append(pieces, reassemble.Piece{Off: erased, Len: gap})
		}
		pieces = append(pieces, reassemble.Piece{Off: b.at, Len: pl.n})
		at[b.at-first.data] = pl
		next = pl.off + pl.n
	}
	v.size = next
	// A few bytes may declare many.
	if v.size > 1<<30 && v.size/256 > size {
		return nil, fmt.Errorf("%d bytes hold %d", size, v.size)
	}
	return pieces, nil
}

// unerased is how many bytes there are of eraseblocks no volume holds, erased ones aside.
func unerased(ctx context.Context, obj io.ReaderAt, vols map[uint32]*volume, first ec, peb, end int64) (n int64, _ error) {
	used := map[int64]bool{}
	for _, v := range vols {
		for _, b := range v.blocks {
			used[b.at-first.data] = true
		}
	}
	p := make([]byte, peb)
	for off := int64(0); off < end; off += peb {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if used[off] {
			continue
		}
		if _, err := obj.ReadAt(p, off); err != nil && err != io.EOF {
			return 0, err
		}
		n += int64(written(p))
	}
	return n, nil
}

// written is how much of p there is before the 0xff it ends with.
func written(p []byte) int {
	n := len(p)
	for n > 0 && p[n-1] == 0xff {
		n--
	}
	return n
}

// erased is past any offset of an image: withErased reads 0xff from it on, as an eraseblock a
// volume has not written is read.
const erased = 1 << 60

type withErased struct{ obj io.ReaderAt }

func (e withErased) ReadAt(p []byte, off int64) (int, error) {
	if off < erased {
		return e.obj.ReadAt(p, off)
	}
	for i := range p {
		p[i] = 0xff
	}
	return len(p), nil
}
