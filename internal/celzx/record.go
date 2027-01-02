package celzx

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
)

// coder is LZMA's adaptive binary range coder, both ways: bit codes the bit given when writing,
// and returns the one read when reading, so that one walk of the model serves both.
type coder struct {
	writing bool
	out     []byte
	low     uint64
	rng     uint32
	cache   byte
	pending int
	in      []byte
	at      int
	code    uint32
	m       model
	f       finder
}

// rawBits are a block's length's that is in the record whole: 4 KiB stored takes 20 bytes more.
const rawBits = 13

// model is the probabilities, of 11 bits, of a zero.
type model struct {
	raw, kind  prob
	rawByte    [256]prob
	rawLen     [1 << rawBits]prob
	match      [3][18]prob
	longest    [2][18]prob
	shorter    [18][256]prob
	choice     [16]prob
	choiceBits [16]prob
}

type prob uint16 // less half, for the zero value to be even odds

func newCoder(in []byte) *coder {
	c := &coder{rng: 1<<32 - 1, in: in, writing: in == nil, pending: 1}
	if !c.writing {
		for range 5 {
			c.code = c.code<<8 | uint32(c.next())
		}
	}
	return c
}

func (c *coder) next() (b byte) {
	if c.at < len(c.in) {
		b = c.in[c.at]
	}
	c.at++
	return b
}

func (c *coder) bit(p *prob, bit int) int {
	v := uint16(*p) + 1024
	bound := c.rng >> 11 * uint32(v)
	if !c.writing {
		if bit = 0; c.code >= bound {
			bit = 1
		}
	}
	if bit == 0 {
		c.rng = bound
		v += (2048 - v) >> 4
	} else {
		if c.writing {
			c.low += uint64(bound)
		} else {
			c.code -= bound
		}
		c.rng -= bound
		v -= v >> 4
	}
	*p = prob(v - 1024)
	for c.rng < 1<<24 {
		c.rng <<= 8
		if c.writing {
			c.shift()
		} else {
			c.code = c.code<<8 | uint32(c.next())
		}
	}
	return bit
}

func (c *coder) shift() {
	if uint32(c.low) < 0xff000000 || c.low>>32 != 0 {
		b := c.cache
		for ; c.pending > 0; c.pending-- {
			c.out = append(c.out, b+byte(c.low>>32))
			b = 0xff
		}
		c.cache = byte(c.low >> 24)
	}
	c.pending++
	c.low = c.low & 0xffffff << 8
}

func (c *coder) finish() []byte {
	for range 5 {
		c.shift()
	}
	return c.out
}

// tree codes v of n bits, the highest first.
func (c *coder) tree(p []prob, v, n int) int {
	at := 1
	for i := n - 1; i >= 0; i-- {
		at = at<<1 | c.bit(&p[at], v>>i&1)
	}
	return at - 1<<n
}

// number codes v by its length and then its bits.
func (c *coder) number(v int) int {
	n := bits.Len(uint(v + 1))
	for i := 1; ; i++ {
		if i == 16 || c.bit(&c.m.choice[i], b2i(i < n)) == 0 {
			n = i
			break
		}
	}
	out := 1
	for i := n - 2; i >= 0; i-- {
		out = out<<1 | c.bit(&c.m.choiceBits[i], (v+1)>>i&1)
	}
	return out - 1
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func bucket(n int) int {
	if n < 12 {
		return n
	}
	return min(10+bits.Len(uint(n-8)), 17)
}

// finder lists what matches at a point of text.
type finder struct {
	text []byte
	prev []int32 // the last place before with the same two bytes, or -1
	last []int32 // of two bytes, where they were last, less base: 0 or under is in an older text
	base int32
}

func (f *finder) reset(text []byte) {
	if f.last == nil {
		f.last = make([]int32, 1<<16)
	}
	f.base += int32(len(f.text))
	f.text, f.prev = text, f.prev[:0]
	for i := range text {
		j := int32(-1)
		if i+1 < len(text) {
			p := &f.last[binary.LittleEndian.Uint16(text[i:])]
			j = max(*p-f.base-1, -1)
			*p = f.base + int32(i) + 1
		}
		f.prev = append(f.prev, j)
	}
}

type match struct{ off, slot, n int }

func (f *finder) length(at, off int) int {
	a, b := f.text[at:], f.text[at-off:]
	most := min(maxMatch, len(a))
	n := 0
	for ; n+8 <= most; n += 8 {
		if x := binary.LittleEndian.Uint64(a[n:]) ^ binary.LittleEndian.Uint64(b[n:]); x != 0 {
			return n + bits.TrailingZeros64(x)/8
		}
	}
	for n < most && a[n] == b[n] {
		n++
	}
	return n
}

// matches are those at at: the repeated offsets, the others from the nearest, and last the ways to
// name one that the encoder has a shorter name for, as it does now and then.
func (f *finder) matches(dst []match, at int, reps [3]int) (ms []match, longest int) {
	ms = dst[:0]
	for s, off := range reps {
		if off > at || s > 0 && off == reps[0] || s > 1 && off == reps[1] {
			continue
		}
		if n := f.length(at, off); n >= 2 {
			ms = append(ms, match{off, s, n})
			longest = max(longest, n)
		}
	}
	for j := f.prev[at]; j >= 0; j = f.prev[j] {
		off := at - int(j)
		if off == reps[0] || off == reps[1] || off == reps[2] {
			continue
		}
		n := f.length(at, off)
		ms = append(ms, match{off, -1, n})
		longest = max(longest, n)
	}
	for s, off := range reps {
		if off > at {
			continue
		}
		n := f.length(at, off)
		if n < 2 {
			continue
		}
		if s > 0 && off == reps[0] || s > 1 && off == reps[1] {
			ms = append(ms, match{off, s, n})
		} else {
			ms = append(ms, match{off, -1, n})
		}
	}
	return ms, longest
}

var errRecord = errors.New("celzx: bad record")

// tokens codes the tokens of text: of each, whether it is a match, how much shorter than the
// longest there is, and which of those as long it is. toks is given when writing.
func (c *coder) tokens(text []byte, toks []token) ([]token, error) {
	f := &c.f
	f.reset(text)
	reps := [3]int{1, 1, 1}
	last := 0 // what the token before was: a literal, a match, one shorter than it could be
	var ms []match
	var out []token
	for at, i := 0, 0; at < len(text); i++ {
		var t token
		if c.writing {
			t = toks[i]
		}
		var longest int
		ms, longest = f.matches(ms, at, reps)
		if longest == 0 || c.bit(&c.m.match[last][bucket(longest)], b2i(t.n > 0)) == 0 {
			if c.writing && t.n > 0 {
				return nil, errRecord
			}
			out = append(out, token{lit: text[at]})
			at++
			last = 0
			continue
		}
		n := longest
		last = 1
		if longest > 2 && c.bit(&c.m.longest[0][bucket(longest)], b2i(t.n < longest)) == 1 {
			n = longest - 1 - c.tree(c.m.shorter[bucket(longest)][:], longest-1-t.n, 8)
			last = 2
		}
		if n < 2 {
			return nil, errRecord
		}
		pick, k := -1, 0
		var got match
		if c.writing {
			for _, m := range ms {
				if m.n >= n {
					if m.off == t.off && m.slot == t.slot {
						pick = k
						break
					}
					k++
				}
			}
			if pick < 0 {
				return nil, errRecord
			}
		}
		pick = c.number(pick)
		k = 0
		found := false
		for _, m := range ms {
			if m.n >= n {
				if k == pick {
					got, found = m, true
					break
				}
				k++
			}
		}
		if !found {
			return nil, errRecord
		}
		out = append(out, token{n: n, off: got.off, slot: got.slot})
		if got.slot >= 0 {
			reps[got.slot], reps[0] = reps[0], got.off
		} else {
			reps = [3]int{got.off, reps[0], reps[1]}
		}
		at += n
	}
	return out, nil
}

// block codes what a block of text is compressed to, z, given when writing, and returns it.
func (c *coder) block(text, z []byte) ([]byte, error) {
	lz := bytes.Clone(text)
	calls(lz, true)
	var bs []*lzxBlock
	raw := 0
	if c.writing {
		var seen []byte
		var err error
		bs, seen, err = parse(z, len(text))
		if err != nil || len(bs) != 1 || !bytes.Equal(seen, lz) || !bytes.Equal(build(bs[0].kind, bs[0].toks), z) {
			raw = 1
		}
	}
	if c.bit(&c.m.raw, raw) == 1 {
		n := c.tree(c.m.rawLen[:], len(z), rawBits)
		out := make([]byte, n)
		for i := range out {
			var b int
			if c.writing {
				b = int(z[i])
			}
			out[i] = byte(c.tree(c.m.rawByte[:], b, 8))
		}
		return out, nil
	}
	kind, toks := 0, []token(nil)
	if c.writing {
		kind, toks = bs[0].kind, bs[0].toks
	}
	kind = verbatim + c.bit(&c.m.kind, kind-verbatim)
	toks, err := c.tokens(lz, toks)
	if err != nil {
		return nil, err
	}
	return build(kind, toks), nil
}

// build is the stream of one LZX block of toks, its codes those the encoder makes of them.
func build(kind int, toks []token) []byte {
	b := &lzxBlock{kind: kind, toks: toks}
	for _, t := range toks {
		b.size += max(t.n, 1)
	}
	al, main, lens := b.predict()
	copy(b.al[:], al)
	copy(b.main[:], main)
	copy(b.len[:], lens)
	return write([]*lzxBlock{b})
}

// MaxPlain is the most text there can be.
const MaxPlain = 1<<24 - 1

func putU24(b []byte, i, v int) { b[3*i], b[3*i+1], b[3*i+2] = byte(v), byte(v>>8), byte(v>>16) }

func u24(b []byte, i int) int { return int(b[3*i]) | int(b[3*i+1])<<8 | int(b[3*i+2])<<16 }

// plainSize is how long the text of z is, as its table says, if z looks to be compressed so.
func plainSize(z []byte) (int, bool) {
	if len(z) < 6 {
		return 0, false
	}
	size := u24(z, 0)
	n := (size + blockLen - 1) / blockLen
	return size, size > 0 && 3*(n+1)+headerLen < len(z) && u24(z, 1) > 3*(n+1)+headerLen && u24(z, 1) <= len(z) &&
		binary.LittleEndian.Uint32(z[3*(n+1):]) == 16
}

// Split is z's text and the record of how it was compressed, from which Join was seen to make z.
func Split(ctx context.Context, z []byte) (plain, record []byte, err error) {
	size, ok := plainSize(z)
	if !ok {
		return nil, nil, errFormat
	}
	c := newCoder(nil)
	n := (size + blockLen - 1) / blockLen
	for i, at := 0, 3*(n+1); i < n; i++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		end, want := u24(z, i+1), min(blockLen, size-i*blockLen)
		if end < at+headerLen || end > len(z) || i == n-1 && end != len(z) {
			return nil, nil, errFormat
		}
		s := z[at+headerLen : end]
		text, err := unpack(s, want)
		if err != nil {
			return nil, nil, fmt.Errorf("block %d: %w", i, err)
		}
		if len(s) >= 1<<rawBits {
			return nil, nil, errFormat
		}
		if _, err := c.block(text, s); err != nil {
			return nil, nil, fmt.Errorf("block %d: %w", i, err)
		}
		plain = append(plain, text...)
		at = end
	}
	record = c.finish()
	if got, err := Join(ctx, plain, record); err != nil {
		return nil, nil, err
	} else if !bytes.Equal(got, z) {
		return nil, nil, errors.New("celzx: does not rebuild")
	}
	return plain, record, nil
}

// Join is Split's inverse.
func Join(ctx context.Context, plain, record []byte) ([]byte, error) {
	n := (len(plain) + blockLen - 1) / blockLen
	if n == 0 || len(plain) > MaxPlain {
		return nil, errRecord
	}
	z := make([]byte, 3*(n+1))
	putU24(z, 0, len(plain))
	c := newCoder(append([]byte{}, record...))
	for i := range n {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		text := plain[i*blockLen : min(len(plain), (i+1)*blockLen)]
		s, err := c.block(text, nil)
		if err != nil {
			return nil, err
		}
		z = appendHeader(z, len(text), len(s))
		z = append(z, s...)
		if len(z) > MaxPlain {
			return nil, errRecord
		}
		putU24(z, i+1, len(z))
	}
	if c.at > len(record)+4 {
		return nil, errRecord
	}
	return z, nil
}

// unpack is the text of the LZX stream z.
func unpack(z []byte, size int) ([]byte, error) {
	r := &bitReader{b: z}
	if r.bits(1) == 1 && r.bits(16)<<16|r.bits(16) == e8Size && r.bits(3) == 3 {
		// Stored: after the size and the padding, three offsets.
		const at = 8 + 12
		if r.bits(24) != size || len(z) < at+size {
			return nil, errFormat
		}
		text := bytes.Clone(z[at : at+size])
		calls(text, false)
		return text, nil
	}
	_, text, err := parse(z, size)
	if err != nil {
		return nil, err
	}
	calls(text, false)
	return text, nil
}
