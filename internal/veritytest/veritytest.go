// Package veritytest makes partition images with dm-verity's hash tree and FEC and an AVB footer,
// for tests: written from their formats, a codeword at a time, sharing nothing with ops/verity.
package veritytest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"
)

const block = 4096

// Tree is the hash tree of img, its top level first.
func Tree(img, salt []byte) []byte {
	if len(img) <= block {
		return nil
	}
	var level []byte
	for b := range slices.Chunk(img, block) {
		h := sha256.Sum256(slices.Concat(salt, b))
		level = append(level, h[:]...)
	}
	for len(level)%block != 0 {
		level = append(level, 0)
	}
	return append(Tree(level, salt), level...)
}

func mul(a, b byte) (p byte) {
	for ; b != 0; b >>= 1 {
		if b&1 != 0 {
			p ^= a
		}
		carry := a&0x80 != 0
		if a <<= 1; carry {
			a ^= 0x1d
		}
	}
	return p
}

// FEC is the parity of data: of each codeword, the remainder of its 253 bytes and two zeros divided
// by (x+1)(x+2).
func FEC(data []byte) []byte {
	rounds := (len(data)/block + 252) / 253
	row := rounds * block
	out := make([]byte, 0, 2*row)
	var word [255]byte
	for i := range row {
		clear(word[:])
		for k := range 253 {
			if at := k*row + i; at < len(data) {
				word[k] = data[at]
			}
		}
		for k := range 253 {
			q := word[k]
			word[k+1] ^= mul(q, 3)
			word[k+2] ^= mul(q, 2)
		}
		out = append(out, word[253], word[254])
	}
	return out
}

// Image is img, its tree, its FEC if fec, and AVB's vbmeta and footer, padded as in a partition.
func Image(img, salt []byte, fec bool) []byte {
	be := binary.BigEndian
	tree := Tree(img, salt)
	out := slices.Concat(img, tree)
	d := make([]byte, 180)
	be.PutUint64(d, 1)
	be.PutUint32(d[16:], 1)
	be.PutUint64(d[20:], uint64(len(img)))
	be.PutUint64(d[28:], uint64(len(img)))
	be.PutUint64(d[36:], uint64(len(tree)))
	be.PutUint32(d[44:], block)
	be.PutUint32(d[48:], block)
	if fec {
		p := FEC(out)
		be.PutUint32(d[52:], 2)
		be.PutUint64(d[56:], uint64(len(out)))
		be.PutUint64(d[64:], uint64(len(p)))
		out = append(out, p...)
	}
	copy(d[72:], "sha256")
	be.PutUint32(d[104:], 4)
	be.PutUint32(d[108:], uint32(len(salt)))
	be.PutUint32(d[112:], 32)
	d = slices.Concat(d, []byte("part"), salt, make([]byte, 32))
	for len(d)%8 != 0 {
		d = append(d, 0)
	}
	be.PutUint64(d[8:], uint64(len(d)-16))
	// A property descriptor before it, which is passed over.
	prop := make([]byte, 16+16+8)
	be.PutUint64(prop[8:], 24)
	be.PutUint64(prop[16:], 1)
	be.PutUint64(prop[24:], 1)
	copy(prop[32:], "k\x00v\x00")
	d = append(prop, d...)

	v := make([]byte, 256)
	copy(v, "AVB0")
	be.PutUint32(v[4:], 1)
	be.PutUint64(v[20:], uint64(len(d)))
	be.PutUint64(v[104:], uint64(len(d)))
	v = append(v, d...)
	foot := make([]byte, 64)
	copy(foot, "AVBf")
	be.PutUint32(foot[4:], 1)
	be.PutUint64(foot[12:], uint64(len(img)))
	be.PutUint64(foot[20:], uint64(len(out)))
	be.PutUint64(foot[28:], uint64(len(v)))
	return slices.Concat(out, v, bytes.Repeat([]byte{0}, 4*block-len(v)-len(foot)), foot)
}
