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

// split calls f with each chunk of b.
func split(b []byte, f func(chunk)) {
	for len(b) > 0 {
		n := len(b)
		if n > minSize {
			var h uint64
			end := min(n, maxSize)
			n = end
			for i := minSize; i < end; i++ {
				h = h<<1 + gear[b[i]]
				if h&mask == 0 {
					n = i + 1
					break
				}
			}
		}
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
	in := map[uint64]bool{}
	split(base, func(c chunk) { in[c.hash] = true })
	var n int64
	for _, c := range t {
		if in[c.hash] {
			n += int64(c.size)
		}
	}
	return n
}
