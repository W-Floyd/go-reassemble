// Package chunks measures how much of one byte string another holds, by content-defined
// chunking: boundaries follow the content, so an insertion moves only the chunks around
// it, and the rest still match wherever they have shifted to.
package chunks

import (
	"hash/maphash"
	"math/rand/v2"
)

const (
	minSize = 2 << 10
	maxSize = 64 << 10
	mask    = 1<<13 - 1 // boundaries about 8 KiB apart, past minSize
)

var (
	gear [256]uint64
	seed = maphash.MakeSeed()
)

func init() {
	r := rand.New(rand.NewPCG(0x6765, 0x6172))
	for i := range gear {
		gear[i] = r.Uint64()
	}
}

type chunk struct {
	hash uint64
	size int
}

// next is the length of b's first chunk. It depends on no more than b's first maxSize
// bytes, so a stream can be cut a buffer at a time.
func next(b []byte) int {
	n := len(b)
	if n <= minSize {
		return n
	}
	var h uint64
	end := min(n, maxSize)
	for i := minSize; i < end; i++ {
		h = h<<1 + gear[b[i]]
		if h&mask == 0 {
			return i + 1
		}
	}
	return end
}

// split calls f with each chunk of b.
func split(b []byte, f func(chunk)) {
	for len(b) > 0 {
		n := next(b)
		f(chunk{maphash.Bytes(seed, b[:n]), n})
		b = b[n:]
	}
}

// Target is a byte string split into chunks, to measure against bases.
type Target []chunk

func Split(b []byte) Target {
	var t Target
	split(b, func(c chunk) { t = append(t, c) })
	return t
}

// Shared is how many of t's bytes are in chunks base also holds.
func (t Target) Shared(base []byte) int64 {
	s := NewSet()
	s.Write(base)
	return t.In(s)
}

// In is how many of t's bytes are in chunks of what was written to s.
func (t Target) In(s *Set) int64 {
	s.flush()
	var n int64
	for _, c := range t {
		if s.seen[c.hash] {
			n += int64(c.size)
		}
	}
	return n
}

// Set is the chunks of the bytes written to it, which it does not keep: a base measured
// as it is built.
type Set struct {
	seen map[uint64]bool
	buf  []byte // buf[off:] is not yet cut: under maxSize, but for the last Write's
	off  int
}

func NewSet() *Set { return &Set{seen: map[uint64]bool{}} }

func (s *Set) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if s.off == len(s.buf) {
			s.buf, s.off = s.buf[:0], 0
			for len(p) >= maxSize { // cut in place: no copy of a large write
				c := next(p)
				s.add(p[:c])
				p = p[c:]
			}
			if len(p) == 0 {
				break
			}
		}
		if s.buf == nil {
			s.buf = make([]byte, 0, 2*maxSize)
		}
		if len(s.buf) == cap(s.buf) {
			s.buf = s.buf[:copy(s.buf, s.buf[s.off:])]
			s.off = 0
		}
		k := min(len(p), cap(s.buf)-len(s.buf))
		s.buf = append(s.buf, p[:k]...)
		p = p[k:]
		for len(s.buf)-s.off >= maxSize {
			c := next(s.buf[s.off:])
			s.add(s.buf[s.off : s.off+c])
			s.off += c
		}
	}
	return n, nil
}

// flush cuts what is left: the end of the stream.
func (s *Set) flush() {
	for s.off < len(s.buf) {
		c := next(s.buf[s.off:])
		s.add(s.buf[s.off : s.off+c])
		s.off += c
	}
}

func (s *Set) add(b []byte) { s.seen[maphash.Bytes(seed, b)] = true }
