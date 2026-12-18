// Package anchors picks content-defined points of bytes, keyed by what follows them: the same
// content anchors at the same points, with the same keys, wherever it sits, so the keys two
// objects share say how much content they share, and where. Points and keys both tolerate a
// few changed bytes near them, as a binary's shifted addresses are.
package anchors

import "math/bits"

const (
	// Span is the bytes a rolling hash covers: points and keys are made of span hashes.
	Span = 16
	// Window is the winnowing window: a point is the least span hash among Window positions
	// (leftmost of ties), so about one point per Window/2 bytes, and content shared over
	// Window+Span bytes keeps one. A change moves a point only if it touches the point's own
	// span or makes a lesser hash in its window.
	Window = 16 << 10
	// Key is the bytes from a point its key covers, and the least gap between points (a run
	// of one byte would otherwise be all points). The key is the least span hash among them,
	// a minhash: a few changed bytes alter it only if they touch the least span.
	Key = 256
)

const ring = 32 << 10 // span hashes kept: at least Window+Key, a power of two

// Points returns b's points and their keys, holding a fixed ring of span hashes whatever b's
// size. b shorter than Window, or with no candidate in any window, has one point, its least
// span, if b is at least Key long.
func Points(b []byte) (offs []int, keys []uint64) {
	if len(b) < Key {
		return nil, nil
	}
	n := len(b) - Span + 1
	var hs [ring]uint64
	// Only a hash under cut can be a window's least, bar about 1 window in 3,000 (e^-8):
	// most positions skip the deque.
	const cut = ^uint64(0) / (Window / 8)
	var dq [ring]int // candidates in the window, their hashes increasing, dq[head%ring] least
	head, tail := 0, 0
	last := -1
	var pending []int // points whose key's spans are not all hashed yet
	least, leastAt := ^uint64(0), 0
	emit := func(i int) {
		if head == tail {
			return
		}
		p := dq[head&(ring-1)]
		if p == last || p+Key > len(b) {
			return
		}
		if np := len(offs) + len(pending); np > 0 && p < lastPoint(offs, pending)+Key {
			return
		}
		last = p
		pending = append(pending, p)
	}
	finish := func(i int) {
		for len(pending) > 0 && i >= pending[0]+Key-Span {
			p := pending[0]
			pending = pending[1:]
			k := ^uint64(0)
			for j := p; j <= p+Key-Span; j++ {
				k = min(k, hs[j&(ring-1)])
			}
			offs, keys = append(offs, p), append(keys, k)
		}
	}
	var h uint64
	for j, c := range b[:Span] {
		h ^= bits.RotateLeft64(table[c], Span-1-j)
	}
	for i := 0; ; i++ {
		m := mix(h)
		hs[i&(ring-1)] = m
		if m < least {
			least, leastAt = m, i
		}
		changed := false
		if head != tail && dq[head&(ring-1)] <= i-Window {
			head++
			changed = true
		}
		if m < cut {
			for tail != head && hs[dq[(tail-1)&(ring-1)]&(ring-1)] > m {
				tail--
			}
			dq[tail&(ring-1)] = i
			tail++
			changed = true
		}
		if i >= Window-1 && (changed || i == Window-1) {
			emit(i)
		}
		if len(pending) > 0 {
			finish(i)
		}
		if i == n-1 {
			break
		}
		h = bits.RotateLeft64(h, 1) ^ bits.RotateLeft64(table[b[i]], Span) ^ table[b[i+Span]]
	}
	if len(offs)+len(pending) == 0 && leastAt+Key <= len(b) {
		pending = append(pending, leastAt)
	}
	finish(n - 1)
	return offs, keys
}

func lastPoint(offs, pending []int) int {
	if len(pending) > 0 {
		return pending[len(pending)-1]
	}
	return offs[len(offs)-1]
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

// mix breaks the buzhash's linearity (XORs of rotations), under which the least hashes favour
// common byte patterns, matching unrelated content by chance.
func mix(h uint64) uint64 {
	h ^= h >> 31
	h *= 0x9e3779b97f4a7c15
	return h ^ h>>29
}

// table is the buzhash's byte values: splitmix64 from a fixed seed, as stored keys will
// depend on them.
var table = func() (t [256]uint64) {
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
