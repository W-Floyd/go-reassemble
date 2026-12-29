// Package partclone is the partclone@1 op: a partclone image, format 0001, of a filesystem
// image. inputs [filesystem, head] or [filesystem, head, checkpoints]; params:
//
//	{"block_size": bytes, "checkpoint": blocks}
//
// The output is the head (the image's header, its unused 4096-byte options area, a byte a
// filesystem block, 1 if the block is stored, and "BiTmAgIc"), then each stored block of the
// filesystem followed by its checksum, a little-endian uint32. The filesystem's other blocks
// are not read.
//
// The checksum is format 0001's: a CRC-32 state (seed 0xffffffff, never inverted) carried
// from block to block, each block adding its first byte block_size times, as partclone's
// CRC did before its read pointer was advanced. checkpoints, when there are any, are the
// states after stored blocks checkpoint-1, 2*checkpoint-1, ...: a range starts from the one
// before it, reading one byte of each block between.
package partclone

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "partclone", Version: 1}

const (
	Magic    = "partclone-image"
	BitMagic = "BiTmAgIc"
	// HeadSize is image_desc_v1: the header, filesystem info and options area, before the
	// bitmap.
	HeadSize = 64 + 4096
	// Seed is the checksum's state before the first block.
	Seed uint32 = 0xffffffff
	// maxBlock bounds a block, read whole and stepped through to make its Checksum.
	maxBlock = 1 << 20
)

type Params struct {
	BlockSize  int64 `json:"block_size"`
	Checkpoint int64 `json:"checkpoint,omitempty"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Partition backups, from the filesystem image"
}

func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1e9} }
func (Op) RangeCost() string {
	return "the range's blocks, the head, and a byte of each stored block since the checkpoint before it"
}

// layout is an image's geometry, from its inputs' sizes.
type layout struct {
	Params
	total, used, head int64
}

func (l layout) checkpoints() int64 {
	if l.Checkpoint == 0 || l.used == 0 {
		return 0
	}
	return (l.used - 1) / l.Checkpoint
}

func plan(params json.RawMessage, inputs []int64, size int64) (layout, error) {
	var l layout
	if err := json.Unmarshal(params, &l.Params); err != nil {
		return l, err
	}
	bs := l.BlockSize
	if bs <= 0 || bs > maxBlock || l.Checkpoint < 0 {
		return l, fmt.Errorf("block_size %d, checkpoint %d", bs, l.Checkpoint)
	}
	if len(inputs) != 2 && len(inputs) != 3 {
		return l, fmt.Errorf("want 2 or 3 inputs, got %d", len(inputs))
	}
	if inputs[0]%bs != 0 {
		return l, fmt.Errorf("a filesystem of %d bytes is not whole %d-byte blocks", inputs[0], bs)
	}
	l.total = inputs[0] / bs
	l.head = HeadSize + l.total + int64(len(BitMagic))
	if inputs[1] != l.head {
		return l, fmt.Errorf("a head of %d bytes, want %d", inputs[1], l.head)
	}
	body := size - l.head
	if body < 0 || body%(bs+4) != 0 || body/(bs+4) > l.total {
		return l, fmt.Errorf("%d bytes are no whole blocks after a %d-byte head", size, l.head)
	}
	l.used = body / (bs + 4)
	n := l.checkpoints()
	if have := int64(len(inputs)) == 3; have != (n > 0) || have && inputs[2] != 4*n {
		return l, fmt.Errorf("want %d checkpoints", n)
	}
	return l, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	_, err := plan(params, inputs, size)
	return err
}

func sizes(inputs []reassemble.Input) []int64 {
	out := make([]int64, len(inputs))
	for i, in := range inputs {
		out[i] = in.Size()
	}
	return out
}

func readAll(in reassemble.Input) ([]byte, error) {
	r, err := in.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b := make([]byte, in.Size())
	_, err = io.ReadFull(r, b)
	return b, err
}

// heads reads the head and checkpoints, and checks the bitmap stores as many blocks as the
// image holds.
func (l layout) heads(inputs []reassemble.Input) (head []byte, cps []uint32, err error) {
	if head, err = readAll(inputs[1]); err != nil {
		return nil, nil, err
	}
	var used int64
	for _, c := range head[HeadSize : HeadSize+l.total] {
		if c == 1 {
			used++
		}
	}
	if used != l.used {
		return nil, nil, fmt.Errorf("partclone: the bitmap stores %d blocks, the image %d", used, l.used)
	}
	if len(inputs) == 3 {
		b, err := readAll(inputs[2])
		if err != nil {
			return nil, nil, err
		}
		for i := 0; i < len(b); i += 4 {
			cps = append(cps, binary.LittleEndian.Uint32(b[i:]))
		}
	}
	return head, cps, nil
}

// Build streams the filesystem, skipping the blocks the bitmap does not store, and checks
// each checkpoint it passes.
func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	l, err := plan(params, sizes(inputs), size)
	if err != nil {
		return err
	}
	head, cps, err := l.heads(inputs)
	if err != nil {
		return err
	}
	fr, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer fr.Close()
	r := bufio.NewReaderSize(fr, 1<<20)
	bw := bufio.NewWriterSize(w, 1<<20)
	if _, err := bw.Write(head); err != nil {
		return err
	}
	ck := NewChecksum(l.BlockSize)
	blk := make([]byte, l.BlockSize+4)
	state, j, skip := Seed, int64(0), int64(0)
	for _, c := range head[HeadSize : HeadSize+l.total] {
		if c != 1 {
			skip += l.BlockSize
			continue
		}
		if j%4096 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if _, err := r.Discard(int(skip)); err != nil {
			return err
		}
		skip = 0
		if _, err := io.ReadFull(r, blk[:l.BlockSize]); err != nil {
			return err
		}
		state = ck.Next(state, blk[0])
		if l.Checkpoint > 0 && (j+1)%l.Checkpoint == 0 && j+1 < l.used && cps[j/l.Checkpoint] != state {
			return fmt.Errorf("partclone: checkpoint %d is %08x, the blocks give %08x", j/l.Checkpoint, cps[j/l.Checkpoint], state)
		}
		binary.LittleEndian.PutUint32(blk[l.BlockSize:], state)
		if _, err := bw.Write(blk); err != nil {
			return err
		}
		j++
	}
	return bw.Flush()
}

// BuildRange writes the head's bytes in [off, off+n), then each stored block the range
// overlaps, its checksum carried from the checkpoint before it.
func (Op) BuildRange(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	l, err := plan(params, sizes(inputs), size)
	if err != nil {
		return err
	}
	if off < 0 || n < 0 {
		return fmt.Errorf("partclone: range [%d, +%d)", off, n)
	}
	end := min(off+n, size)
	if off >= end {
		return nil
	}
	head, cps, err := l.heads(inputs)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	if off < l.head {
		if _, err := bw.Write(head[off:min(end, l.head)]); err != nil {
			return err
		}
	}
	if end <= l.head {
		return bw.Flush()
	}
	stride := l.BlockSize + 4
	first, last := (max(off, l.head)-l.head)/stride, (end-1-l.head)/stride
	from, state := int64(0), Seed
	if l.Checkpoint > 0 && first >= l.Checkpoint {
		k := first / l.Checkpoint
		from, state = k*l.Checkpoint, cps[k-1]
	}
	// The filesystem block of each stored block from from to last.
	var at []int64
	j := int64(0)
	for b, c := range head[HeadSize : HeadSize+l.total] {
		if c != 1 {
			continue
		}
		if j >= from {
			at = append(at, int64(b))
		}
		if j++; j > last {
			break
		}
	}
	fs, err := inputs[0].ReaderAt()
	if err != nil {
		return err
	}
	ck := NewChecksum(l.BlockSize)
	blk := make([]byte, stride)
	for i, b := range at {
		if i%4096 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		j := from + int64(i)
		if j < first {
			if _, err := fs.ReadAt(blk[:1], b*l.BlockSize); err != nil {
				return err
			}
			state = ck.Next(state, blk[0])
			continue
		}
		if k, err := fs.ReadAt(blk[:l.BlockSize], b*l.BlockSize); int64(k) < l.BlockSize {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
		state = ck.Next(state, blk[0])
		binary.LittleEndian.PutUint32(blk[l.BlockSize:], state)
		x := l.head + j*stride
		if _, err := bw.Write(blk[max(off, x)-x : min(end, x+stride)-x]); err != nil {
			return err
		}
	}
	return bw.Flush()
}

// Checksum advances format 0001's checksum a block at a time. The CRC is linear: n steps of
// byte c from state s are n steps of zero from s, XORed with n steps of c from zero, each a
// table lookup.
type Checksum struct {
	zero [4][256]uint32 // block_size steps of zero, from each byte of the state
	byte [256]uint32    // block_size steps of a byte, from zero
}

var checksums sync.Map // block size: *Checksum

func NewChecksum(blockSize int64) *Checksum {
	if c, ok := checksums.Load(blockSize); ok {
		return c.(*Checksum)
	}
	steps := func(s uint32, c byte) uint32 {
		for range blockSize {
			s = s>>8 ^ crc32.IEEETable[byte(s)^c]
		}
		return s
	}
	ck := new(Checksum)
	for bit := range 32 {
		v := steps(1<<bit, 0)
		for x := range 256 {
			if x>>(bit%8)&1 != 0 {
				ck.zero[bit/8][x] ^= v
			}
		}
	}
	for bit := range 8 {
		v := steps(0, 1<<bit)
		for x := range 256 {
			if x>>bit&1 != 0 {
				ck.byte[x] ^= v
			}
		}
	}
	c, _ := checksums.LoadOrStore(blockSize, ck)
	return c.(*Checksum)
}

// Next is the state after a block whose first byte is first, from state s.
func (c *Checksum) Next(s uint32, first byte) uint32 {
	return c.zero[0][byte(s)] ^ c.zero[1][byte(s>>8)] ^ c.zero[2][byte(s>>16)] ^ c.zero[3][s>>24] ^ c.byte[first]
}
