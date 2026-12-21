// Package anchors picks content-defined points of bytes, keyed by what follows them: the same
// content anchors at the same points, with the same keys, wherever it sits, so the keys two
// objects share say how much content they share, and where. Points and keys both tolerate a
// few changed bytes near them, as a binary's shifted addresses are.
package anchors

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"slices"
)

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

// Points returns b's points and their keys. b shorter than Window, or with no candidate in
// any window, has one point, its least span, if b is at least Key long.
func Points(b []byte) (offs []int, keys []uint64) {
	s := new(Stream)
	s.Write(b)
	return s.Finish()
}

// Stream finds the points of bytes written to it, in any pieces, holding a fixed ring of
// span hashes whatever their total.
type Stream struct {
	n       int // bytes written
	h       uint64
	tail    [Span]byte // the last Span bytes, at their offset mod Span
	hs      [ring]uint64
	dq      [ring]int // candidates in the window, their hashes increasing, dq[head%ring] least
	head    int
	dqTail  int
	last    int
	pending []int // points whose key's spans are not all hashed yet
	least   uint64
	leastAt int
	leastK  uint64 // the least span's key, once hashed: the fallback point
	leastOK bool
	offs    []int
	keys    []uint64
}

// Only a hash under cut can be a window's least, bar about 1 window in 3,000 (e^-8): most
// positions skip the deque.
const cut = ^uint64(0) / (Window / 8)

func (s *Stream) Write(b []byte) (int, error) {
	if s.n == 0 {
		s.last, s.least = -1, ^uint64(0)
	}
	// The hot state in locals, written back at the end.
	n, h, least, head, dqTail := s.n, s.h, s.least, s.head, s.dqTail
	hs, dq, tail := &s.hs, &s.dq, &s.tail
	for _, c := range b {
		out := tail[n%Span]
		tail[n%Span] = c
		n++
		i := n - Span // the span ending at this byte
		switch {
		case i < 0:
			continue
		case i == 0:
			for j := range Span {
				h ^= bits.RotateLeft64(table[tail[j]], Span-1-j)
			}
		default:
			h = bits.RotateLeft64(h, 1) ^ bits.RotateLeft64(table[out], Span) ^ table[c]
		}
		m := mix(h)
		hs[i&(ring-1)] = m
		if m < least {
			least, s.leastAt, s.leastOK = m, i, false
		}
		changed := false
		if head != dqTail && dq[head&(ring-1)] <= i-Window {
			head++
			changed = true
		}
		if m < cut {
			for dqTail != head && hs[dq[(dqTail-1)&(ring-1)]&(ring-1)] > m {
				dqTail--
			}
			dq[dqTail&(ring-1)] = i
			dqTail++
			changed = true
		}
		// Rare: a candidate moved, the first window filled, or a point or the fallback's key
		// is due.
		if changed || i == Window-1 || len(s.pending) > 0 || !s.leastOK {
			s.head, s.dqTail = head, dqTail
			s.rare(i, changed)
		}
	}
	s.n, s.h, s.least, s.head, s.dqTail = n, h, least, head, dqTail
	return len(b), nil
}

// rare is span i's work that most spans skip.
func (s *Stream) rare(i int, changed bool) {
	if !s.leastOK && i == s.leastAt+Key-Span {
		s.leastK, s.leastOK = s.keyOf(s.leastAt), true
	}
	if i >= Window-1 && (changed || i == Window-1) && s.head != s.dqTail {
		p := s.dq[s.head&(ring-1)]
		if p != s.last && (len(s.offs)+len(s.pending) == 0 || p >= lastPoint(s.offs, s.pending)+Key) {
			s.last = p
			s.pending = append(s.pending, p)
		}
	}
	for len(s.pending) > 0 && i >= s.pending[0]+Key-Span {
		p := s.pending[0]
		s.pending = s.pending[1:]
		s.offs, s.keys = append(s.offs, p), append(s.keys, s.keyOf(p))
	}
}

// keyOf is the least span hash of the Key bytes from p, all hashed and still in the ring.
func (s *Stream) keyOf(p int) uint64 {
	k := ^uint64(0)
	for j := p; j <= p+Key-Span; j++ {
		k = min(k, s.hs[j&(ring-1)])
	}
	return k
}

// Finish returns the points: those whose key's Key bytes were all written.
func (s *Stream) Finish() (offs []int, keys []uint64) {
	if len(s.offs) == 0 && s.leastOK {
		return []int{s.leastAt}, []uint64{s.leastK}
	}
	return s.offs, s.keys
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
	return SetOf(keys)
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

// Encode packs points as a signature stores them: their count, then each offset's gap from the
// one before and each key, as uvarints and 8 little-endian bytes.
func Encode(offs []int, keys []uint64) []byte {
	b := binary.AppendUvarint(nil, uint64(len(offs)))
	prev := 0
	for i, o := range offs {
		b = binary.AppendUvarint(b, uint64(o-prev))
		b = binary.LittleEndian.AppendUint64(b, keys[i])
		prev = o
	}
	return b
}

// Decode reads what Encode wrote.
func Decode(b []byte) (offs []int, keys []uint64, err error) {
	n, k := binary.Uvarint(b)
	if k <= 0 || n > uint64(len(b)) {
		return nil, nil, errors.New("anchors: a bad count")
	}
	b = b[k:]
	prev := 0
	for range n {
		gap, k := binary.Uvarint(b)
		if k <= 0 || len(b) < k+8 {
			return nil, nil, errors.New("anchors: truncated")
		}
		prev += int(gap)
		offs, keys = append(offs, prev), append(keys, binary.LittleEndian.Uint64(b[k:]))
		b = b[k+8:]
	}
	if len(b) != 0 {
		return nil, nil, errors.New("anchors: bytes past the points")
	}
	return offs, keys, nil
}

// SetOf is keys as a Set.
func SetOf(keys []uint64) Set {
	s := make(Set, len(keys))
	for _, k := range keys {
		s[k] = struct{}{}
	}
	return s
}

// Sample thins keys, deduplicated, to about max, each kept standing for scale of them:
// those whose hash's top log2(scale) bits are clear. A key one object keeps at some scale,
// every object holding it keeps at that scale or less, so an object's kept keys found in
// another's, times its scale, estimate the keys they share.
func Sample(keys []uint64, max int) (kept []uint64, scale int) {
	kept = slices.Clone(keys)
	slices.Sort(kept)
	kept = slices.Compact(kept)
	r := 0
	for len(kept)>>r > max && r < 63 {
		r++
	}
	if r == 0 {
		return kept, 1
	}
	return slices.DeleteFunc(kept, func(k uint64) bool { return (k*0x9e3779b97f4a7c15)>>(64-r) != 0 }), 1 << r
}
