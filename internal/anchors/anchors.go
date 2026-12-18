// Package anchors picks content-defined points of bytes, keyed by what follows them: the same
// content anchors at the same points wherever it sits, so the keys two objects share say how
// much content they share, and where.
package anchors

import (
	"github.com/cespare/xxhash/v2"
)

const (
	// Bits sets the spacing: a point where a gear hash's top Bits bits are zero, about one
	// every 2^Bits bytes (one per ~9 KB with the minimum gap).
	Bits = 13
	// Key is the bytes from a point its key hashes, and the least gap between points: a run of
	// one byte would otherwise anchor at every offset.
	Key = 256
)

// Points returns b's anchors: their offsets, and the xxhash of the Key bytes from each.
func Points(b []byte) (offs []int, keys []uint64) {
	var h uint64
	next := 64 // the gear hash covers the last 64 bytes
	for i := 0; i+Key <= len(b); i++ {
		h = h<<1 + gear[b[i]]
		if i >= next && h>>(64-Bits) == 0 {
			offs = append(offs, i)
			keys = append(keys, xxhash.Sum64(b[i:i+Key]))
			next = i + Key
		}
	}
	return offs, keys
}

// Set is the keys of an object's anchors.
type Set map[uint64]struct{}

func Keys(b []byte) Set {
	_, keys := Points(b)
	s := make(Set, len(keys))
	for _, k := range keys {
		s[k] = struct{}{}
	}
	return s
}

// Shared counts the keys of target found in base, of target's.
func Shared(base, target Set) (shared, total int) {
	for k := range target {
		if _, ok := base[k]; ok {
			shared++
		}
	}
	return shared, len(target)
}

var gear = func() (t [256]uint64) {
	// splitmix64 from a fixed seed: the points must never change, as stored keys depend on them.
	x := uint64(0x9e3779b97f4a7c15)
	for i := range t {
		x += 0x9e3779b97f4a7c15
		z := x
		z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
		z = (z ^ z>>27) * 0x94d049bb133111eb
		t[i] = z ^ z>>31
	}
	return
}()
