// Package xxh32 is the XXH32 hash.
package xxh32

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

var errState = errors.New("xxh32: malformed hash state")

// Hash is XXH32 with seed 0, as LZ4 frames record it. No maintained Go package offers it
// alone; it is small enough to keep here, checked against the reference vectors.
type Hash struct {
	v     [4]uint32
	buf   [16]byte
	nbuf  int
	total uint64
}

const (
	xxp1 uint32 = 2654435761
	xxp2 uint32 = 2246822519
	xxp3 uint32 = 3266489917
	xxp4 uint32 = 668265263
	xxp5 uint32 = 374761393
)

func New() *Hash { x := &Hash{}; x.Reset(); return x }

func (x *Hash) Reset() {
	p1, p2 := xxp1, xxp2 // variables, so the seed's sums wrap
	*x = Hash{v: [4]uint32{p1 + p2, p2, 0, -p1}}
}

func xxRound(v, in uint32) uint32 { return bits.RotateLeft32(v+in*xxp2, 13) * xxp1 }

func (x *Hash) stripe(b []byte) {
	for i := range x.v {
		x.v[i] = xxRound(x.v[i], binary.LittleEndian.Uint32(b[4*i:]))
	}
}

func (x *Hash) Write(p []byte) (int, error) {
	n := len(p)
	x.total += uint64(n)
	if x.nbuf > 0 {
		k := copy(x.buf[x.nbuf:], p)
		x.nbuf += k
		p = p[k:]
		if x.nbuf < 16 {
			return n, nil
		}
		x.stripe(x.buf[:])
		x.nbuf = 0
	}
	for ; len(p) >= 16; p = p[16:] {
		x.stripe(p)
	}
	x.nbuf = copy(x.buf[:], p)
	return n, nil
}

func (x *Hash) Sum(in []byte) []byte {
	var h uint32
	if x.total >= 16 {
		h = bits.RotateLeft32(x.v[0], 1) + bits.RotateLeft32(x.v[1], 7) + bits.RotateLeft32(x.v[2], 12) + bits.RotateLeft32(x.v[3], 18)
	} else {
		h = x.v[2] + xxp5
	}
	h += uint32(x.total)
	p := x.buf[:x.nbuf]
	for ; len(p) >= 4; p = p[4:] {
		h = bits.RotateLeft32(h+binary.LittleEndian.Uint32(p)*xxp3, 17) * xxp4
	}
	for _, b := range p {
		h = bits.RotateLeft32(h+uint32(b)*xxp5, 11) * xxp1
	}
	h ^= h >> 15
	h *= xxp2
	h ^= h >> 13
	h *= xxp3
	h ^= h >> 16
	return binary.BigEndian.AppendUint32(in, h)
}

func (x *Hash) Size() int      { return 4 }
func (x *Hash) BlockSize() int { return 16 }

func (x *Hash) MarshalBinary() ([]byte, error) {
	b := binary.LittleEndian.AppendUint64(nil, x.total)
	for _, v := range x.v {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	return append(b, x.buf[:x.nbuf]...), nil
}

func (x *Hash) UnmarshalBinary(p []byte) error {
	if len(p) < 24 || uint64(len(p)-24) != binary.LittleEndian.Uint64(p)%16 {
		return errState
	}
	x.total = binary.LittleEndian.Uint64(p)
	for i := range x.v {
		x.v[i] = binary.LittleEndian.Uint32(p[8+4*i:])
	}
	x.nbuf = copy(x.buf[:], p[24:])
	return nil
}

// Sum32 is the hash so far.
func (x *Hash) Sum32() uint32 { return binary.BigEndian.Uint32(x.Sum(nil)) }

// Sum is p's hash.
func Sum(p []byte) uint32 {
	x := New()
	x.Write(p)
	return x.Sum32()
}
