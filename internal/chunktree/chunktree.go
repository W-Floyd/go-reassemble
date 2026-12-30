// Package chunktree hashes an object in fixed groups of bytes, so that any range of it can be
// checked by reading only the groups that cover it. In a BLAKE3 store a group's leaf is its
// chaining value in the object's BLAKE3 tree, so the table of leaves checks against the
// identity hash itself; in a SHA-256 store the leaves are plain SHA-256s, trusted as the
// store records them.
package chunktree

import (
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math/bits"
	"runtime"
	"sync"

	"lukechampine.com/blake3/guts"
)

// GroupLog is log2 of a group's size in bytes. A table costs 32 bytes a group (40 KB a GB);
// a range reads and checks whole groups, so it builds up to two groups more than it serves.
const GroupLog = 18

// GroupSize is a group's size.
const GroupSize = 1 << GroupLog

// Groups is how many groups an object of size bytes has: an object of one group has no table.
func Groups(size int64) int64 { return max(1, (size+GroupSize-1)/GroupSize) }

// Leaf is group i's leaf: its full bytes, the last group of an object being short.
func Leaf(blake3 bool, p []byte, i uint64) [32]byte {
	if !blake3 {
		return sha256.Sum256(p)
	}
	return cvBytes(guts.ChainingValue(compressGroup(p, i*(GroupSize/guts.ChunkSize))))
}

// Root is the BLAKE3 hash of an object of more than one group, from its leaves.
func Root(leaves [][32]byte) [32]byte {
	return cvBytes(guts.ChainingValue(merge(leaves, guts.FlagRoot)))
}

func merge(leaves [][32]byte, flags uint32) guts.Node {
	mid := 1 << (bits.Len(uint(len(leaves)-1)) - 1)
	return guts.ParentNode(sub(leaves[:mid]), sub(leaves[mid:]), &guts.IV, flags)
}

func sub(leaves [][32]byte) [8]uint32 {
	if len(leaves) == 1 {
		return bytesCV(leaves[0][:])
	}
	return guts.ChainingValue(merge(leaves, 0))
}

// Parse reads the table of an object of size bytes. In a BLAKE3 store it checks the leaves
// against id, the object's identity hash.
func Parse(b []byte, size int64, blake3 bool, id [32]byte) ([][32]byte, error) {
	g := Groups(size)
	if g < 2 {
		return nil, errors.New("chunktree: an object of one group has no table")
	}
	if int64(len(b)) != 1+32*g || b[0] != GroupLog {
		return nil, fmt.Errorf("chunktree: table of %d bytes, want %d groups of 2^%d", len(b), g, GroupLog)
	}
	leaves := make([][32]byte, g)
	for i := range leaves {
		copy(leaves[i][:], b[1+32*i:])
	}
	if blake3 && Root(leaves) != id {
		return nil, errors.New("chunktree: table does not match the identity hash")
	}
	return leaves, nil
}

// Hasher is the identity hash that also takes the table of leaves of what it is written.
type Hasher struct {
	blake3 bool
	id     hash.Hash // SHA-256's; BLAKE3's comes from the leaves
	buf    []byte    // the last group, kept even when full: an object of one group is its own root
	n      int64
	blocks []*[blockLeaves][32]byte
	nleaf  int

	wide bool    // leaves taken on goroutines, across cores
	full []group // to be handed to one
	wg   sync.WaitGroup
	sem  chan struct{}
}

const blockLeaves = 1024

// handGroups is how many groups a goroutine takes at once. With every core busy each waits its
// turn, so the more it then does the better: 2.6 GB/s with one, 3.2 with 4, and 4.1 with 16, which
// hold four times the memory (BenchmarkHasherWideBusy, on a 16-core M4).
const handGroups = 4

// group is one whose leaf is to be taken into slot.
type group struct {
	slot *[32]byte
	buf  []byte
	i    uint64
}

var groupBufs = sync.Pool{New: func() any { b := make([]byte, 0, GroupSize); return &b }}

// New is a hasher for a store of BLAKE3 or SHA-256. A wide one takes its groups' leaves
// across every core: only BLAKE3 has a tree to take them in, so wide implies blake3.
func New(blake3, wide bool) *Hasher {
	h := &Hasher{blake3: blake3, wide: wide && blake3}
	if !blake3 {
		h.id = sha256.New()
	}
	if h.wide {
		h.sem = make(chan struct{}, 2*runtime.GOMAXPROCS(0))
	}
	return h
}

func (h *Hasher) Write(p []byte) (int, error) {
	n := len(p)
	if h.id != nil {
		h.id.Write(p)
	}
	h.n += int64(n)
	for len(p) > 0 {
		if len(h.buf) == GroupSize {
			h.flush()
		}
		if h.buf == nil && h.wide {
			h.buf = (*groupBufs.Get().(*[]byte))[:0]
		}
		k := min(len(p), GroupSize-len(h.buf))
		h.buf = append(h.buf, p[:k]...)
		p = p[k:]
	}
	return n, nil
}

// flush takes the leaf of the full group in buf.
func (h *Hasher) flush() {
	i := h.nleaf
	h.nleaf++
	if i/blockLeaves == len(h.blocks) {
		h.blocks = append(h.blocks, new([blockLeaves][32]byte))
	}
	slot := &h.blocks[i/blockLeaves][i%blockLeaves]
	if !h.wide {
		*slot = Leaf(h.blake3, h.buf, uint64(i))
		h.buf = h.buf[:0]
		return
	}
	h.full = append(h.full, group{slot, h.buf, uint64(i)})
	h.buf = nil
	if len(h.full) == handGroups {
		h.hand()
	}
}

func (h *Hasher) hand() {
	gs := h.full
	h.full = nil
	h.sem <- struct{}{}
	h.wg.Add(1)
	go func() {
		for _, g := range gs {
			*g.slot = Leaf(true, g.buf, g.i)
			groupBufs.Put(&g.buf)
		}
		<-h.sem
		h.wg.Done()
	}()
}

// settle returns once every full group's leaf is taken.
func (h *Hasher) settle() {
	if len(h.full) > 0 {
		h.hand()
	}
	h.wg.Wait()
}

// leaves are every group's, the last included; nil for an object of one group.
func (h *Hasher) leaves() [][32]byte {
	if h.nleaf == 0 {
		return nil
	}
	h.settle()
	ls := make([][32]byte, 0, h.nleaf+1)
	for i := range h.nleaf {
		ls = append(ls, h.blocks[i/blockLeaves][i%blockLeaves])
	}
	return append(ls, Leaf(h.blake3, h.buf, uint64(h.nleaf)))
}

// Sum appends the identity hash; it may be called more than once.
func (h *Hasher) Sum(b []byte) []byte {
	if h.id != nil {
		return h.id.Sum(b)
	}
	var r [32]byte
	if ls := h.leaves(); ls != nil {
		r = Root(ls)
	} else {
		n := compressGroup(h.buf, 0)
		n.Flags |= guts.FlagRoot
		r = cvBytes(guts.ChainingValue(n))
	}
	return append(b, r[:]...)
}

// Table is the table of what was written, nil if it is one group.
func (h *Hasher) Table() []byte {
	ls := h.leaves()
	if ls == nil {
		return nil
	}
	b := make([]byte, 1, 1+32*len(ls))
	b[0] = GroupLog
	for _, l := range ls {
		b = append(b, l[:]...)
	}
	return b
}

// MarshalBinary is the state of h, for UnmarshalBinary of a hasher of the same hash to go on
// from: BLAKE3 or not, the bytes taken, SHA-256's own state, the leaves, the last group.
func (h *Hasher) MarshalBinary() ([]byte, error) {
	h.settle()
	b := []byte{0}
	if h.blake3 {
		b[0] = 1
	}
	b = binary.LittleEndian.AppendUint64(b, uint64(h.n))
	var id []byte
	if h.id != nil {
		var err error
		if id, err = h.id.(encoding.BinaryMarshaler).MarshalBinary(); err != nil {
			return nil, err
		}
	}
	b = append(binary.LittleEndian.AppendUint32(b, uint32(len(id))), id...)
	b = binary.LittleEndian.AppendUint64(b, uint64(h.nleaf))
	for i := range h.nleaf {
		b = append(b, h.blocks[i/blockLeaves][i%blockLeaves][:]...)
	}
	return append(b, h.buf...), nil
}

// UnmarshalBinary sets h, New's, to a state MarshalBinary gave.
func (h *Hasher) UnmarshalBinary(b []byte) error {
	bad := errors.New("chunktree: malformed hasher state")
	if len(b) < 13 || (b[0] == 1) != h.blake3 {
		return bad
	}
	n, k := binary.LittleEndian.Uint64(b[1:]), int(binary.LittleEndian.Uint32(b[9:]))
	b = b[13:]
	if k > len(b)-8 {
		return bad
	}
	id := b[:k]
	leaves := binary.LittleEndian.Uint64(b[k:])
	b = b[k+8:]
	if leaves > uint64(len(b)/32) || uint64(len(b))-32*leaves > GroupSize || n != leaves*GroupSize+uint64(len(b))-32*leaves {
		return bad
	}
	h.Reset()
	if h.id != nil {
		if err := h.id.(encoding.BinaryUnmarshaler).UnmarshalBinary(id); err != nil {
			return err
		}
	}
	h.n, h.nleaf = int64(n), int(leaves)
	for i := range h.nleaf {
		if i%blockLeaves == 0 {
			h.blocks = append(h.blocks, new([blockLeaves][32]byte))
		}
		copy(h.blocks[i/blockLeaves][i%blockLeaves][:], b[32*i:])
	}
	h.buf = append(make([]byte, 0, GroupSize), b[32*h.nleaf:]...)
	return nil
}

func (h *Hasher) Reset() {
	h.settle()
	*h = *New(h.blake3, h.wide)
}

func (h *Hasher) Size() int      { return 32 }
func (h *Hasher) BlockSize() int { return 64 }

// compressGroup is lukechampine.com/blake3/bao's: p's chunks, from chunk counter, merged.
func compressGroup(p []byte, counter uint64) guts.Node {
	var stack [54 - guts.MaxSIMD][8]uint32
	var sc uint64
	push := func(cv [8]uint32) {
		i := 0
		for sc&(1<<i) != 0 {
			cv = guts.ChainingValue(guts.ParentNode(stack[i], cv, &guts.IV, 0))
			i++
		}
		stack[i] = cv
		sc++
	}
	var buf [guts.MaxSIMD * guts.ChunkSize]byte
	var buflen int
	for len(p) > 0 {
		if buflen == len(buf) {
			push(guts.ChainingValue(guts.CompressBuffer(&buf, buflen, &guts.IV, counter+sc*guts.MaxSIMD, 0)))
			buflen = 0
		}
		n := copy(buf[buflen:], p)
		buflen += n
		p = p[n:]
	}
	n := guts.CompressBuffer(&buf, buflen, &guts.IV, counter+sc*guts.MaxSIMD, 0)
	for i := bits.TrailingZeros64(sc); i < bits.Len64(sc); i++ {
		if sc&(1<<i) != 0 {
			n = guts.ParentNode(stack[i], guts.ChainingValue(n), &guts.IV, 0)
		}
	}
	return n
}

func cvBytes(cv [8]uint32) (b [32]byte) {
	for i, w := range cv {
		binary.LittleEndian.PutUint32(b[4*i:], w)
	}
	return b
}

func bytesCV(b []byte) (cv [8]uint32) {
	for i := range cv {
		cv[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	return cv
}
