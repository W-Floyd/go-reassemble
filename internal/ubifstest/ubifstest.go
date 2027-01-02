// Package ubifstest makes small UBIFS images for tests: no mkfs.ubifs runs everywhere they do.
package ubifstest

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"slices"

	"github.com/W-Floyd/go-lzo"
	"github.com/W-Floyd/go-lzo/lzo1x"
	"github.com/klauspost/compress/flate"
	"github.com/klauspost/compress/zstd"
)

const (
	// LEB is an image's eraseblock size.
	LEB = 124 << 10
	// Block is the most of a file one node holds.
	Block = 4096
)

var le = binary.LittleEndian

// Image is an image being written: each node after the last, in the sequence written.
type Image struct {
	Flags uint32
	lebs  [][]byte
	seq   uint64
}

func (m *Image) node(kind byte, body []byte) {
	m.seq++
	b := make([]byte, 24, 24+len(body))
	le.PutUint32(b, 0x06101831)
	le.PutUint64(b[8:], m.seq)
	le.PutUint32(b[16:], uint32(24+len(body)))
	b[20] = kind
	b = append(b, body...)
	le.PutUint32(b[4:], ^crc32.ChecksumIEEE(b[8:]))
	k := len(m.lebs) - 1
	if k < 0 || len(m.lebs[k])+len(b) > LEB {
		m.lebs = append(m.lebs, nil)
		k++
	}
	m.lebs[k] = append(m.lebs[k], b...)
	for len(m.lebs[k])%8 != 0 {
		m.lebs[k] = append(m.lebs[k], 0xce)
	}
}

// Bytes is the image, its last eraseblock whole.
func (m *Image) Bytes() []byte {
	var super Image
	b := make([]byte, 4096-24)
	le.PutUint32(b[28-24:], m.Flags)
	le.PutUint32(b[36-24:], LEB)
	super.node(6, b)
	out := make([]byte, 0, LEB*(1+len(m.lebs)))
	for _, l := range append(super.lebs, m.lebs...) {
		out = append(out, l...)
		out = append(out, bytes.Repeat([]byte{0xff}, LEB-len(l))...)
	}
	return out
}

// Inode writes an inode: mode has its type.
func (m *Image) Inode(ino uint32, mode uint32, size int64) {
	b := make([]byte, 160-24)
	le.PutUint32(b, ino)
	le.PutUint64(b[48-24:], uint64(size))
	le.PutUint32(b[92-24:], 1)
	le.PutUint32(b[104-24:], mode)
	m.node(0, b)
}

// Entry writes name in the directory dir: ino's, or 0 to remove it.
func (m *Image) Entry(dir uint32, name string, ino uint32) {
	b := make([]byte, 56-24)
	le.PutUint32(b, dir)
	le.PutUint32(b[4:], 2<<29|crc32.ChecksumIEEE([]byte(name))>>3)
	le.PutUint64(b[40-24:], uint64(ino))
	le.PutUint16(b[50-24:], uint16(len(name)))
	m.node(2, append(append(b, name...), 0))
}

// Truncate writes that ino was cut to size.
func (m *Image) Truncate(ino uint32, old, size int64) {
	b := make([]byte, 56-24)
	le.PutUint32(b, ino)
	le.PutUint64(b[40-24:], uint64(old))
	le.PutUint64(b[48-24:], uint64(size))
	m.node(4, b)
}

// Packer makes a block's payload, and says how: a data node's compression.
type Packer func(plain []byte) (payload []byte, how uint16)

func Stored(b []byte) ([]byte, uint16) { return b, 0 }

// LZO is as mkfs.ubifs packs at level 8.
func LZO(level int) Packer {
	return func(b []byte) ([]byte, uint16) { return lzoed(lzo1x.Compress(context.Background(), nil, b, level)) }
}

// LZOBy is as e packs: Variant1v15 is the kernel's since 3.9, Variant1 of BuildOld before.
func LZOBy(e lzo.Encoder) Packer {
	return func(b []byte) ([]byte, uint16) { return lzoed(e.Compress(context.Background(), nil, b)) }
}

func lzoed(b []byte, err error) ([]byte, uint16) {
	if err != nil {
		panic(err)
	}
	return b, 1
}

// Literals is LZO1X no compressor writes, if b repeats: b, of 4 to 238 bytes, as it is.
func Literals(b []byte) ([]byte, uint16) {
	return slices.Concat([]byte{byte(17 + len(b))}, b, []byte{0x11, 0, 0}), 1
}

func Zlib(b []byte) ([]byte, uint16) {
	var out bytes.Buffer
	w, _ := flate.NewWriter(&out, 6)
	w.Write(b)
	w.Close()
	return out.Bytes(), 2
}

func Zstd(b []byte) ([]byte, uint16) {
	e, _ := zstd.NewWriter(nil)
	defer e.Close()
	return e.EncodeAll(b, nil), 3
}

// Data writes block num of ino.
func (m *Image) Data(ino, num uint32, plain []byte, pack Packer) {
	p, how := pack(plain)
	m.Payload(ino, num, len(plain), p, how)
}

// Payload writes block num of ino, of n bytes packed to p.
func (m *Image) Payload(ino, num uint32, n int, p []byte, how uint16) {
	b := make([]byte, 48-24)
	le.PutUint32(b, ino)
	le.PutUint32(b[4:], 1<<29|num)
	le.PutUint32(b[40-24:], uint32(n))
	le.PutUint16(b[44-24:], how)
	m.node(1, append(b, p...))
}

// File writes a file of data in directory dir, its blocks by pack.
func (m *Image) File(dir uint32, name string, ino uint32, data []byte, pack Packer) {
	n := uint32(0)
	for b := range slices.Chunk(data, Block) {
		m.Data(ino, n, b, pack)
		n++
	}
	m.Inode(ino, 0o100644, int64(len(data)))
	m.Entry(dir, name, ino)
}
