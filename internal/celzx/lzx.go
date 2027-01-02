// Package celzx rebuilds Windows CE ROM compression (4 KiB blocks, each an LZX stream of its own)
// from what it holds and a record of the encoder's choices. What Join makes of a record is celzx@1's
// output, and so frozen.
package celzx

import (
	"encoding/binary"
	"errors"
)

const (
	blockLen  = 4096
	slots     = 32 // of a 64 KiB window
	mainSyms  = 256 + 8*slots
	lenSyms   = 249
	preSyms   = 20
	e8Size    = 12_000_000
	maxMatch  = 257
	maxLen    = 16
	verbatim  = 1
	aligned   = 2
	headerLen = 16
)

var errFormat = errors.New("celzx: not compressed so")

var slotBase, slotBits = func() (b [slots + 1]int, x [slots]int) {
	for i := range slots {
		if i >= 4 {
			x[i] = i/2 - 1
		}
		b[i+1] = b[i] + 1<<x[i]
	}
	return
}()

// token is a literal (n 0) or a match; slot is the repeated offset it names, or -1.
type token struct {
	n, off, slot int
	lit          byte
}

// lzxBlock is an LZX block: its tokens and the lengths of its codes.
type lzxBlock struct {
	kind int
	size int
	toks []token
	al   [8]byte
	main [mainSyms]byte
	len  [lenSyms]byte
}

// bitReader reads 16-bit little-endian words, each from its highest bit.
type bitReader struct {
	b    []byte
	at   int // in bits
	over bool
}

// peek is the next 24 bits, zeros past the end.
func (r *bitReader) peek() int {
	var v uint64
	for i := range 3 {
		v <<= 16
		if w := (r.at/16 + i) * 2; w+1 < len(r.b) {
			v |= uint64(binary.LittleEndian.Uint16(r.b[w:]))
		}
	}
	return int(v >> (24 - r.at%16) & (1<<24 - 1))
}

func (r *bitReader) skip(n int) {
	r.at += n
	r.over = r.over || r.at > len(r.b)/2*16
}

// bits reads up to 24.
func (r *bitReader) bits(n int) int {
	v := r.peek() >> (24 - n)
	r.skip(n)
	return v
}

type bitWriter struct {
	b []byte
	v uint32
	n int
}

func (w *bitWriter) bits(v, n int) {
	for i := n - 1; i >= 0; i-- {
		w.v = w.v<<1 | uint32(v>>i)&1
		if w.n++; w.n == 16 {
			w.b = binary.LittleEndian.AppendUint16(w.b, uint16(w.v))
			w.v, w.n = 0, 0
		}
	}
}

func (w *bitWriter) finish() []byte {
	if w.n > 0 {
		w.bits(0, 16-w.n)
	}
	return w.b
}

// codes are the canonical codes of lens.
func codes(lens []byte) []int {
	var count, next [maxLen + 2]int
	for _, l := range lens {
		count[l]++
	}
	count[0] = 0
	for l := 1; l <= maxLen; l++ {
		next[l+1] = (next[l] + count[l]) << 1
	}
	out := make([]int, len(lens))
	for i, l := range lens {
		if l > 0 {
			out[i] = next[l]
			next[l]++
		}
	}
	return out
}

// decoder reads canonical codes.
type decoder struct {
	count [maxLen + 1]int
	syms  []int
}

func newDecoder(lens []byte) *decoder {
	d := &decoder{}
	for l := 1; l <= maxLen; l++ {
		for s, x := range lens {
			if int(x) == l {
				d.count[l]++
				d.syms = append(d.syms, s)
			}
		}
	}
	return d
}

func (d *decoder) read(r *bitReader) int {
	code, first, index := 0, 0, 0
	next := r.peek()
	for l := 1; l <= maxLen; l++ {
		code |= next >> (24 - l) & 1
		c := d.count[l]
		if code-first < c {
			if r.skip(l); r.over {
				return -1
			}
			return d.syms[index+code-first]
		}
		index += c
		first = (first + c) << 1
		code <<= 1
	}
	return -1
}

func readLens(r *bitReader, lens []byte) error {
	var pre [preSyms]byte
	for i := range pre {
		pre[i] = byte(r.bits(4))
	}
	d := newDecoder(pre[:])
	delta := func(i, s int) byte { return byte((int(lens[i]) - s + 17) % 17) }
	for i := 0; i < len(lens); {
		s := d.read(r)
		n, v := 1, byte(0)
		switch {
		case s < 0:
			return errFormat
		case s < 17:
			v = delta(i, s)
		case s == 17:
			n = 4 + r.bits(4)
		case s == 18:
			n = 20 + r.bits(5)
		default:
			n = 4 + r.bits(1)
			if s = d.read(r); s < 0 || s > 16 {
				return errFormat
			}
			v = delta(i, s)
		}
		if i+n > len(lens) {
			return errFormat
		}
		for range n {
			lens[i] = v
			i++
		}
	}
	return nil
}

func writeLens(w *bitWriter, prev, lens []byte) {
	type op struct{ s, extra, bits int }
	var ops []op
	var freq [preSyms]int
	add := func(s, extra, bits int) { ops = append(ops, op{s, extra, bits}); freq[s]++ }
	for i := 0; i < len(lens); {
		run := 1
		for i+run < len(lens) && lens[i+run] == lens[i] {
			run++
		}
		// The encoder stops a run a length short of a different one.
		most := 5
		if lens[i] == 0 {
			most = 51
		}
		if run > most {
			run = most
		} else {
			run--
		}
		d := (int(prev[i]) - int(lens[i]) + 17) % 17
		switch {
		case lens[i] == 0 && run >= 20:
			add(18, run-20, 5)
		case lens[i] == 0 && run >= 4:
			add(17, run-4, 4)
		case lens[i] != 0 && run >= 4:
			add(19, run-4, 1)
			add(d, 0, 0)
		default:
			run = 1
			add(d, 0, 0)
		}
		i += run
	}
	pre := huffman(freq[:], maxLen-1)
	for _, l := range pre {
		w.bits(int(l), 4)
	}
	c := codes(pre)
	for _, o := range ops {
		w.bits(c[o.s], int(pre[o.s]))
		w.bits(o.extra, o.bits)
	}
}

// symbols are a token's in the main tree and the length tree (-1 for none), and its offset's slot.
func (t token) symbols() (m, l, slot, extra int) {
	if t.n == 0 {
		return int(t.lit), -1, 0, 0
	}
	slot = t.slot
	if slot < 0 {
		f := t.off + 2
		for slot = 3; slotBase[slot+1] <= f; slot++ {
		}
		extra = f - slotBase[slot]
	}
	h, l := min(t.n-2, 7), -1
	if h == 7 {
		l = t.n - 9
	}
	return 256 + slot<<3 + h, l, slot, extra
}

// parse reads the LZX stream z, which holds size bytes. The text is as the encoder saw it, its
// calls translated.
func parse(z []byte, size int) (blocks []*lzxBlock, text []byte, err error) {
	r := &bitReader{b: z}
	if r.bits(1) != 1 || r.bits(16)<<16|r.bits(16) != e8Size {
		return nil, nil, errFormat
	}
	reps := [3]int{1, 1, 1}
	var prev lzxBlock
	for len(text) < size {
		b := &lzxBlock{kind: r.bits(3), size: r.bits(24), main: prev.main, len: prev.len}
		if b.kind != verbatim && b.kind != aligned || b.size == 0 || b.size > size-len(text) {
			return nil, nil, errFormat
		}
		var ad *decoder
		if b.kind == aligned {
			for i := range b.al {
				b.al[i] = byte(r.bits(3))
			}
			ad = newDecoder(b.al[:])
		}
		for _, l := range [][]byte{b.main[:256], b.main[256:], b.len[:]} {
			if err := readLens(r, l); err != nil {
				return nil, nil, err
			}
		}
		md, ld := newDecoder(b.main[:]), newDecoder(b.len[:])
		for end := len(text) + b.size; len(text) < end; {
			s := md.read(r)
			if s < 0 {
				return nil, nil, errFormat
			}
			if s < 256 {
				b.toks = append(b.toks, token{lit: byte(s)})
				text = append(text, byte(s))
				continue
			}
			t := token{n: (s-256)&7 + 2, slot: (s - 256) >> 3}
			if t.n == 9 {
				l := ld.read(r)
				if l < 0 {
					return nil, nil, errFormat
				}
				t.n += l
			}
			if t.slot < 3 {
				t.off = reps[t.slot]
				reps[t.slot], reps[0] = reps[0], t.off
			} else {
				x := slotBits[t.slot]
				f := slotBase[t.slot]
				if ad != nil && x >= 3 {
					f += r.bits(x-3) << 3
					a := ad.read(r)
					if a < 0 {
						return nil, nil, errFormat
					}
					f += a
				} else {
					f += r.bits(x)
				}
				t.off, t.slot = f-2, -1
				reps[2], reps[1], reps[0] = reps[1], reps[0], t.off
			}
			if t.off > len(text) || t.n > end-len(text) {
				return nil, nil, errFormat
			}
			for range t.n {
				text = append(text, text[len(text)-t.off])
			}
			b.toks = append(b.toks, t)
		}
		blocks = append(blocks, b)
		prev = *b
	}
	if r.over {
		return nil, nil, errFormat
	}
	return blocks, text, nil
}

// predict are the code lengths b's tokens lead to.
func (b *lzxBlock) predict() (al, main, lens []byte) {
	af, mf, lf := make([]int, 8), make([]int, mainSyms), make([]int, lenSyms)
	for _, t := range b.toks {
		m, l, slot, extra := t.symbols()
		mf[m]++
		if l >= 0 {
			lf[l]++
		}
		if t.n > 0 && slotBits[slot] >= 3 {
			af[extra&7]++
		}
	}
	return huffman(af, 7), huffman(mf, maxLen), huffman(lf, maxLen)
}

func write(blocks []*lzxBlock) []byte {
	w := &bitWriter{}
	w.bits(1, 1)
	w.bits(e8Size>>16, 16)
	w.bits(e8Size&0xffff, 16)
	prev := &lzxBlock{}
	for _, b := range blocks {
		w.bits(b.kind, 3)
		w.bits(b.size, 24)
		if b.kind == aligned {
			for _, l := range b.al {
				w.bits(int(l), 3)
			}
		}
		writeLens(w, prev.main[:256], b.main[:256])
		writeLens(w, prev.main[256:], b.main[256:])
		writeLens(w, prev.len[:], b.len[:])
		ac, mc, lc := codes(b.al[:]), codes(b.main[:]), codes(b.len[:])
		for _, t := range b.toks {
			m, l, slot, extra := t.symbols()
			w.bits(mc[m], int(b.main[m]))
			if l >= 0 {
				w.bits(lc[l], int(b.len[l]))
			}
			if t.n == 0 {
				continue
			}
			if x := slotBits[slot]; b.kind == aligned && x >= 3 {
				w.bits(extra>>3, x-3)
				w.bits(ac[extra&7], int(b.al[extra&7]))
			} else {
				w.bits(extra, x)
			}
		}
		prev = b
	}
	return w.finish()
}

// huffman is the code of ar002's maketree (Okumura, public domain): a heap of the symbols, ties as
// it orders them, and lengths over limit shortened.
func huffman(freq []int, limit int) []byte {
	n := len(freq)
	lens := make([]byte, n)
	f := append(make([]int, 0, 2*n), freq...)
	heap := []int{0}
	for i, x := range freq {
		if x > 0 {
			heap = append(heap, i)
		}
	}
	switch len(heap) {
	case 1:
		return lens
	case 2:
		// A code of one symbol gets another, for its bit to mean something.
		lens[heap[1]] = 1
		if heap[1] == 0 {
			lens[1] = 1
		} else {
			lens[0] = 1
		}
		return lens
	}
	down := func(i int) {
		k := heap[i]
		for 2*i < len(heap) {
			j := 2 * i
			if j+1 < len(heap) && f[heap[j]] > f[heap[j+1]] {
				j++
			}
			if f[k] <= f[heap[j]] {
				break
			}
			heap[i] = heap[j]
			i = j
		}
		heap[i] = k
	}
	for i := (len(heap) - 1) / 2; i >= 1; i-- {
		down(i)
	}
	var sorted []int
	kids := map[int][2]int{}
	for len(heap) > 2 {
		i := heap[1]
		if i < n {
			sorted = append(sorted, i)
		}
		heap[1] = heap[len(heap)-1]
		heap = heap[:len(heap)-1]
		down(1)
		j := heap[1]
		if j < n {
			sorted = append(sorted, j)
		}
		kids[len(f)] = [2]int{i, j}
		heap[1] = len(f)
		f = append(f, f[i]+f[j])
		down(1)
	}
	count := make([]int, limit+1)
	var walk func(node, depth int)
	walk = func(node, depth int) {
		if node < n {
			count[min(depth, limit)]++
			return
		}
		walk(kids[node][0], depth+1)
		walk(kids[node][1], depth+1)
	}
	walk(heap[1], 0)
	over := -(1 << limit)
	for l := 1; l <= limit; l++ {
		over += count[l] << (limit - l)
	}
	for ; over > 0; over-- {
		count[limit]--
		for l := limit - 1; l > 0; l-- {
			if count[l] > 0 {
				count[l]--
				count[l+1] += 2
				break
			}
		}
	}
	for l := limit; l > 0; l-- {
		for range count[l] {
			lens[sorted[0]] = byte(l)
			sorted = sorted[1:]
		}
	}
	return lens
}

// calls translates the targets of x86 calls in b between relative and absolute, as LZX does,
// whatever b is code for.
func calls(b []byte, absolute bool) {
	for i := 0; i < len(b)-10; i++ {
		if b[i] != 0xe8 {
			continue
		}
		v := int(int32(binary.LittleEndian.Uint32(b[i+1:])))
		if v >= -i && v < e8Size {
			switch {
			case absolute && v < e8Size-i:
				v += i
			case absolute:
				v -= e8Size
			case v >= 0:
				v -= i
			default:
				v += e8Size
			}
			binary.LittleEndian.PutUint32(b[i+1:], uint32(v))
		}
		i += 4
	}
}
