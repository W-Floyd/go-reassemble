// Package ndsc is the page compressor of ZIPVFS databases whose header names "ndsc": an LZ of
// byte-aligned tokens, and the encoder that writes it, worked out from such files, whose
// choices Encoder repeats. zipvfs@2's output is Encoder's: no change may alter one byte of it.
package ndsc

import (
	"errors"
	"slices"
)

// A page is items, eight to a control byte before them, its bits from the top: 0, a literal
// byte; 1, a token of kind k (4 bits) and v (12 bits):
//
//	k 0   v+16 literal bytes, which follow
//	k 1   the byte before, v+3 times
//	k 2   a match of n+16 bytes, n the byte after, at distance v+n+16
//	k 3+  a match of k bytes at distance v+k
const (
	minMatch = 3
	maxMatch = 255 + 16
	maxV     = 1<<12 - 1
	maxRun   = maxV + 3
	maxLits  = maxV + 16
)

var errPage = errors.New("ndsc: not a page")

// Decode appends the page src holds, of at most max bytes, to dst; failing, it returns dst
// with what it decoded.
func Decode(dst, src []byte, max int) ([]byte, error) {
	base := len(dst)
	for i := 0; i < len(src); {
		c := src[i]
		i++
		for bit := 0; bit < 8 && i < len(src); bit, c = bit+1, c<<1 {
			if c&0x80 == 0 {
				if len(dst)-base >= max {
					return dst, errPage
				}
				dst = append(dst, src[i])
				i++
				continue
			}
			if i+2 > len(src) {
				return dst, errPage
			}
			k, v := int(src[i]>>4), int(src[i]&15)<<8|int(src[i+1])
			i += 2
			n, have := k, len(dst)-base
			switch k {
			case 0:
				n = v + 16
				if n > len(src)-i || have+n > max {
					return dst, errPage
				}
				dst = append(dst, src[i:i+n]...)
				i += n
				continue
			case 1:
				n = v + 3
				if have == 0 || have+n > max {
					return dst, errPage
				}
				b := dst[len(dst)-1]
				for range n {
					dst = append(dst, b)
				}
				continue
			case 2:
				if i == len(src) {
					return dst, errPage
				}
				n = int(src[i]) + 16
				i++
			}
			if v+n > have || have+n > max {
				return dst, errPage
			}
			from := len(dst) - v - n
			dst = append(dst, dst[from:from+n]...)
		}
	}
	return dst, nil
}

// Encoder compresses pages, one at a time. It takes at each byte the longest match (the nearest of those), or a run if as long,
// unless the next byte's is longer. Nothing matches the page's first byte, and no run starts
// at its second.
type Encoder struct {
	head [1 << 15]int32 // positions+1
	prev []int32
	put  int // positions below are in the chains
	dst  []byte
	ctl  int
	bits int
}

type choice struct{ n, dist int } // dist 0: a run

func hash3(p []byte) uint32 {
	return (uint32(p[0])<<16 | uint32(p[1])<<8 | uint32(p[2])) * 0x9E3779B1 >> 17
}

func (e *Encoder) choose(p []byte, pos int) choice {
	var c choice
	if pos+minMatch <= len(p) {
		for ; e.put < pos; e.put++ {
			if e.put > 0 {
				h := hash3(p[e.put:])
				e.prev[e.put] = e.head[h]
				e.head[h] = int32(e.put + 1)
			}
		}
		rest := p[pos:]
		for q := int(e.head[hash3(rest)]) - 1; q >= 0; q = int(e.prev[q]) - 1 {
			d := pos - q
			if d > maxV+maxMatch {
				break
			}
			lim := min(d, maxMatch, len(rest))
			if lim <= c.n || p[q+c.n] != rest[c.n] {
				continue
			}
			n := 0
			for n < lim && p[q+n] == rest[n] {
				n++
			}
			if n >= minMatch && n > c.n && d-n <= maxV {
				if c = (choice{n, d}); n == maxMatch {
					break
				}
			}
		}
	}
	if pos >= 2 {
		n, b := 0, p[pos-1]
		for pos+n < len(p) && n < maxRun && p[pos+n] == b {
			n++
		}
		if n >= 3 && n >= c.n {
			c = choice{n, 0}
		}
	}
	return c
}

func (e *Encoder) item(token bool) {
	if e.bits == 8 {
		e.ctl, e.bits = len(e.dst), 0
		e.dst = append(e.dst, 0)
	}
	if token {
		e.dst[e.ctl] |= 0x80 >> e.bits
	}
	e.bits++
}

func (e *Encoder) literals(b []byte) {
	for len(b) > 16 {
		n := min(len(b), maxLits)
		e.item(true)
		e.dst = append(e.dst, byte((n-16)>>8), byte(n-16))
		e.dst = append(e.dst, b[:n]...)
		b = b[n:]
	}
	for _, x := range b {
		e.item(false)
		e.dst = append(e.dst, x)
	}
}

// Encode appends page p, compressed, to dst.
func (e *Encoder) Encode(dst, p []byte) []byte {
	clear(e.head[:])
	if len(e.prev) < len(p) {
		e.prev = make([]int32, len(p))
	}
	e.put, e.dst, e.bits = 0, dst, 8
	lit := 0
	for pos, c := 0, e.choose(p, 0); pos < len(p); {
		if c.n == 0 {
			if pos++; pos < len(p) {
				c = e.choose(p, pos)
			}
			continue
		}
		if pos+1 < len(p) {
			if next := e.choose(p, pos+1); next.n > c.n {
				pos, c = pos+1, next
				continue
			}
		}
		e.literals(p[lit:pos])
		e.item(true)
		switch v := c.dist - c.n; {
		case c.dist == 0:
			e.dst = append(e.dst, 1<<4|byte((c.n-3)>>8), byte(c.n-3))
		case c.n < 16:
			e.dst = append(e.dst, byte(c.n<<4|v>>8), byte(v))
		default:
			e.dst = append(e.dst, 2<<4|byte(v>>8), byte(v), byte(c.n-16))
		}
		pos += c.n
		if lit = pos; pos < len(p) {
			c = e.choose(p, pos)
		}
	}
	e.literals(p[lit:])
	dst, e.dst = e.dst, nil
	return dst
}

// EncodeEach appends the pages lying end to end in src, the ith ending at ends[i], to dst,
// compressed, end to end, and returns where each ends.
func (e *Encoder) EncodeEach(dst, src []byte, ends []int64) ([]byte, []int64) {
	dst = slices.Grow(dst, len(src)/2)
	outs, from := make([]int64, len(ends)), int64(0)
	for i, end := range ends {
		dst = e.Encode(dst, src[from:end])
		outs[i], from = int64(len(dst)), end
	}
	return dst, outs
}
