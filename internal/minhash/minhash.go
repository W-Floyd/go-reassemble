// Package minhash estimates how much of two byte strings a delta encoder would find in
// common: MinHash over sampled 64-byte windows. The gear hash below depends only on the last
// 64 bytes read, and about one position in 256 is kept as a feature, so an edit changes only
// the features within 64 bytes of it: edits a few KiB apart, which spoil every
// content-defined chunk, leave most features alone (spike/simhash).
//
// A second signature takes 32-byte windows (the gear shifted by 2): values changed every few
// dozen bytes, as in a new release of a table, spoil nearly every 64-byte window but leave
// some 32-byte ones (a pair whose delta was 34% of the target alone: 0.055 at 64 bytes, 0.164
// at 32; unrelated files 0 at both).
//
// Signatures are stored, so everything here is fixed: a change makes every stored one stale.
package minhash

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

const (
	// K is the number of minima: the estimate's standard error is about 0.04 at 0.3.
	K = 128
	// Rows a band: two objects sharing any of the K/Rows band keys are candidates. A delta is
	// worth storing from about 0.28 (half shared, or 1 byte edited every 128); bands of 2 find
	// pairs at 0.28 99.4% of the time, where bands of 4 find them 17% and catch only pairs
	// over 0.6. They also find pairs at 0.05 15% of the time, which ranking then turns away.
	Rows  = 2
	Bands = K / Rows
	// Size is the length of a marshaled signature.
	Size = 8 * K

	window   = 64
	window32 = 32
	sample   = 1<<8 - 1
)

var gear, mixers = func() (g [256]uint64, m [K]uint64) {
	var s uint64 = 0x6d696e68617368
	for i := range g {
		g[i] = splitmix(&s)
	}
	for i := range m {
		m[i] = splitmix(&s) | 1
	}
	return
}()

func splitmix(s *uint64) uint64 {
	*s += 0x9e3779b97f4a7c15
	z := *s
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

// Sig is a signature: the least of each of K permutations of an object's features.
type Sig [K]uint64

// Sigs are an object's signatures over 64- and 32-byte windows.
type Sigs struct{ W64, W32 Sig }

// Hasher computes signatures from bytes written to it in pieces of any size.
type Hasher struct {
	h, h32 uint64
	n      int64
	sigs   Sigs
}

func New() *Hasher {
	h := &Hasher{}
	for i := range K {
		h.sigs.W64[i], h.sigs.W32[i] = ^uint64(0), ^uint64(0)
	}
	return h
}

func (h *Hasher) Write(p []byte) (int, error) {
	g, g32, n := h.h, h.h32, h.n
	for _, c := range p {
		g = g<<1 + gear[c]
		g32 = g32<<2 + gear[c]
		n++
		if g&sample == 0 && n > window {
			h.sigs.W64.add(g)
		}
		if g32&sample == 0 && n > window32 {
			h.sigs.W32.add(g32)
		}
	}
	h.h, h.h32, h.n = g, g32, n
	return len(p), nil
}

func (s *Sig) add(f uint64) {
	for i := range s {
		v := bits.RotateLeft64(f*mixers[i], 31) * mixers[K-1-i]
		s[i] = min(s[i], v)
	}
}

func (h *Hasher) Sum() Sigs { return h.sigs }

func Sum(b []byte) Sigs {
	h := New()
	h.Write(b)
	return h.Sum()
}

// Similarity is the greater of the two windows' estimates.
func (s *Sigs) Similarity(t *Sigs) float64 {
	return max(s.W64.Similarity(&t.W64), s.W32.Similarity(&t.W32))
}

// Empty is whether neither signature has a feature.
func (s *Sigs) Empty() bool { return s.W64.Empty() && s.W32.Empty() }

// BandKeys are both signatures' keys, the 32-byte one's in bands of their own.
func (s *Sigs) BandKeys() []uint64 { return append(s.W64.bandKeys(0), s.W32.bandKeys(Bands)...) }

func (s *Sigs) MarshalBinary() ([]byte, error) {
	a, _ := s.W64.MarshalBinary()
	b, _ := s.W32.MarshalBinary()
	return append(a, b...), nil
}

func (s *Sigs) UnmarshalBinary(b []byte) error {
	if len(b) != 2*Size {
		return errors.New("minhash: signatures of the wrong length")
	}
	if err := s.W64.UnmarshalBinary(b[:Size]); err != nil {
		return err
	}
	return s.W32.UnmarshalBinary(b[Size:])
}

// Empty is whether s has no features: too short, or too uniform, to be compared.
func (s *Sig) Empty() bool { return s[0] == ^uint64(0) }

// Similarity estimates the Jaccard index of s's and t's features. Content one shares with the
// other's own, in proportion f of each, scores about f/(2-f): half shared is a third.
func (s *Sig) Similarity(t *Sig) float64 {
	if s.Empty() || t.Empty() {
		return 0
	}
	n := 0
	for i := range s {
		if s[i] == t[i] {
			n++
		}
	}
	return float64(n) / K
}

// bandKeys are s's keys in a band index, numbered from first, none if it is empty.
func (s *Sig) bandKeys(first int) []uint64 {
	if s.Empty() {
		return nil
	}
	out := make([]uint64, Bands)
	for b := range out {
		k := uint64(first + b)
		for _, v := range s[b*Rows : (b+1)*Rows] {
			k = (k ^ v) * 0x9e3779b97f4a7c15
			k ^= k >> 29
		}
		out[b] = k
	}
	return out
}

func (s *Sig) MarshalBinary() ([]byte, error) {
	b := make([]byte, Size)
	for i, v := range s {
		binary.LittleEndian.PutUint64(b[8*i:], v)
	}
	return b, nil
}

func (s *Sig) UnmarshalBinary(b []byte) error {
	if len(b) != Size {
		return errors.New("minhash: signature of the wrong length")
	}
	for i := range s {
		s[i] = binary.LittleEndian.Uint64(b[8*i:])
	}
	return nil
}
