//go:build ignore

// Command reparse is a spike: an LZMA stream kept as its plain text and corrections to a cheap
// guess of its encoder's choices, so that it is made again without that encoder's search. See
// ../REPORT.md. It needs go-lzma's internal packages, so it is built in a copy of that module:
//
//	cp main.go GO-LZMA/reparse/ && cd GO-LZMA && go run reparse/main.go PLAIN PACKED ...
//
// PACKED is of xz --format=raw --lzma1=preset=6 (or 9e, with -dict 67108864 -nice 273 -cut 512).
package main

import (
	"bytes"
	"flag"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/W-Floyd/go-lzma/internal/coder"
	"github.com/W-Floyd/go-lzma/lzma"
)

// side codes bits by adaptive probabilities, either way.
type side struct {
	enc       *coder.RangeEncoder // nil to decode
	in        []byte
	rng, code uint32
}

func decoder(b []byte) *side {
	s := &side{in: b[1:], rng: 1<<32 - 1}
	for range 4 {
		s.shift()
	}
	return s
}

func (s *side) shift() {
	s.code <<= 8
	if len(s.in) > 0 {
		s.code |= uint32(s.in[0])
		s.in = s.in[1:]
	}
}

func (s *side) bit(p *uint16, b uint32) uint32 {
	if s.enc != nil {
		s.enc.Bit(p, b)
		return b
	}
	if s.rng < 1<<24 {
		s.rng <<= 8
		s.shift()
	}
	v := uint32(*p)
	bound := s.rng >> 11 * v
	if s.code < bound {
		s.rng = bound
		*p = uint16(v + (2048-v)>>5)
		return 0
	}
	s.rng -= bound
	s.code -= bound
	*p = uint16(v - v>>5)
	return 1
}

func (s *side) tree(p []uint16, v, n uint32) uint32 {
	m := uint32(1)
	for i := int(n) - 1; i >= 0; i-- {
		m = m<<1 | s.bit(&p[m], v>>i&1)
	}
	return m - 1<<n
}

func (s *side) direct(v, n uint32) uint32 {
	r := uint32(0)
	for i := int(n) - 1; i >= 0; i-- {
		h := uint16(1024)
		r = r<<1 | s.bit(&h, v>>i&1)
	}
	return r
}

// finder is hash chains, cut short.
type finder struct {
	data       []byte
	h2, h3, h4 []uint32
	prev       []uint32
	depth      int
	dict       uint32
	at         int        // the next to insert
	long       [][]uint32 // by the first bytes, as many as longs says
	longs      []int
}

var longs []int
var workers, cut int

// longHash is of the first k bytes at i, 5 to 32, all of which must be there.
func longHash(d []byte, i, k int) uint32 {
	v := le64(d, i)
	if k <= 8 {
		return uint32(v << (64 - 8*k) * 0x9E3779B97F4A7C15 >> (64 - longBits))
	}
	h := v * 0x9E3779B97F4A7C15
	for j := 8; j+8 < k; j += 8 {
		h = (bits.RotateLeft64(h, 29) ^ le64(d, i+j)) * 0x9E3779B97F4A7C15
	}
	return uint32((bits.RotateLeft64(h, 29) ^ le64(d, i+k-8)) * 0x9E3779B97F4A7C15 >> (64 - longBits))
}

const longBits = 20

const hashBits = 18

func newFinder(data []byte, depth int, dict uint32) *finder {
	return &finder{data: data, h2: make([]uint32, 1<<16), h3: make([]uint32, 1<<16), h4: make([]uint32, 1<<hashBits), prev: make([]uint32, len(data)), depth: depth, dict: dict, longs: longs, long: tables(len(longs))}
}

func tables(n int) (t [][]uint32) {
	for range n {
		t = append(t, make([]uint32, 1<<longBits))
	}
	return t
}

func load32(b []byte, i int) uint32 {
	_ = b[i+3]
	return uint32(b[i]) | uint32(b[i+1])<<8 | uint32(b[i+2])<<16 | uint32(b[i+3])<<24
}

// find inserts all before and at i, and lists the matches there, longer ones farther.
func (f *finder) find(i int, list []coder.Pair) []coder.Pair {
	list = list[:0]
	if f.depth < 0 {
		return list
	}
	d := f.data
	limit := min(coder.MaxMatch, len(d)-i)
	for ; f.at < i && f.at+4 <= len(d); f.at++ {
		v := load32(d, f.at)
		a, b, c := v&0xffff, v<<8*2654435761>>16, v*2654435761>>(32-hashBits)
		now := uint32(f.at + 1)
		f.h2[a], f.h3[b] = now, now
		f.prev[f.at] = f.h4[c]
		f.h4[c] = now
		if f.at+32 <= len(d) {
			for t, k := range f.longs {
				f.long[t][longHash(d, f.at, k)] = now
			}
		}
	}
	if limit < 4 {
		return list
	}
	v := load32(d, i)
	a, b, c := v&0xffff, v<<8*2654435761>>16, v*2654435761>>(32-hashBits)
	now := uint32(i + 1)
	best := 1
	try := func(p uint32) {
		if p == 0 || now-p > f.dict {
			return
		}
		j := int(p) - 1
		if n := same(d, j, i, limit); n > best {
			best = n
			list = append(list, coder.Pair{N: uint32(n), Dist: now - p - 1})
		}
	}
	p2, p3, p4 := f.h2[a], f.h3[b], f.h4[c]
	try(p2)
	if p3 != p2 {
		try(p3)
	}
	if best < limit {
		list = chain(d, f.prev, i, p4, f.dict, f.depth, limit, max(best, 3), list)
		if n := len(list); n > 0 {
			best = int(list[n-1].N)
		}
	}
	if i+32 <= len(d) {
		for t, k := range f.longs {
			h := &f.long[t][longHash(d, i, k)]
			try(*h)
			*h = now
		}
	}
	f.h2[a], f.h3[b] = now, now
	f.prev[i] = p4
	f.h4[c] = now
	f.at = i + 1
	return list
}

func same(d []byte, a, b, limit int) int {
	n := 0
	for ; n+8 <= limit; n += 8 {
		x := le64(d, a+n) ^ le64(d, b+n)
		if x != 0 {
			return n + bits.TrailingZeros64(x)/8
		}
	}
	for n < limit && d[a+n] == d[b+n] {
		n++
	}
	return n
}

func le64(b []byte, i int) uint64 {
	_ = b[i+7]
	return uint64(b[i]) | uint64(b[i+1])<<8 | uint64(b[i+2])<<16 | uint64(b[i+3])<<24 | uint64(b[i+4])<<32 | uint64(b[i+5])<<40 | uint64(b[i+6])<<48 | uint64(b[i+7])<<56
}

type model struct {
	isMatch [12 * 12 * 8 * 4]uint16
	isRep   [1 << 14]uint16
	short   [1 << 10]uint16
	which   [1 << 12]uint16
	full    [1 << 12]uint16
	less    [16][512]uint16
	known   [64]uint16
	rank    [1 << 10]uint16
	escLen  [512]uint16
	escSlot [4][64]uint16
}

func (m *model) reset() {
	for _, p := range [][]uint16{m.isMatch[:], m.isRep[:], m.short[:], m.which[:], m.full[:], m.known[:], m.rank[:], m.escLen[:]} {
		for i := range p {
			p[i] = 1024
		}
	}
	for i := range m.less {
		for j := range m.less[i] {
			m.less[i][j] = 1024
		}
	}
	for i := range m.escSlot {
		for j := range m.escSlot[i] {
			m.escSlot[i][j] = 1024
		}
	}
}

func bucket(n int) int { // 0 to 11
	switch {
	case n < 7:
		return n
	case n < 10:
		return 7
	case n < 16:
		return 8
	case n < 32:
		return 9
	case n < 64:
		return 10
	}
	return 11
}

func dbucket(d uint32) int { // 0 to 7
	return min(7, bits.Len32(d)/3)
}

func b2(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

type stats struct{ packets, unknown int }

// walk goes over the choices for data. It codes want's by s, or gets them of it, and gives each to
// put.
func walk(data []byte, dict uint32, depth int, s *side, want []coder.Packet, put func(p coder.Packet, at int)) (st stats) {
	f := newFinder(data, depth, dict)
	m := new(model)
	m.reset()
	var reps [4]uint32
	state := uint8(0)
	var here []coder.Pair
	last := 0
	for at, k := 0, 0; at < len(data); k++ {
		here = f.find(at, here)
		main, dist := 0, uint32(0)
		if n := len(here); n > 0 {
			main, dist = int(here[n-1].N), here[n-1].Dist
		}
		limit := min(coder.MaxMatch, len(data)-at)
		var rl [4]int
		best := 0
		for i, r := range reps {
			if int(r) < at && data[at] == data[at-int(r)-1] {
				rl[i] = same(data, at-int(r)-1, at, limit)
			}
			if rl[i] > rl[best] {
				best = i
			}
		}
		var p coder.Packet
		if s.enc != nil {
			p = want[k]
		}
		bm, br := bucket(main), bucket(rl[best])
		b0 := min(rl[0], 1)
		ctx := (((bm*12+br)*8+dbucket(dist))*2+b0)*2 + int(b2(state >= 7))
		if s.bit(&m.isMatch[ctx], b2(p.Kind != coder.Literal)) == 0 {
			p = coder.Packet{Kind: coder.Literal, Len: 1}
		} else if s.bit(&m.isRep[(bm*12+br)*8+dbucket(dist)], b2(p.Kind != coder.Match)) == 1 {
			sh := s.bit(&m.short[bucket(rl[0])*12+bm], b2(p.Kind == coder.ShortRep))
			if sh == 1 {
				p = coder.Packet{Kind: coder.ShortRep, Len: 1, Dist: reps[0]}
			} else {
				i := uint32(p.Kind - coder.Rep0)
				i = s.tree(m.which[(best*16+int(b2(rl[0] >= 2)|b2(rl[1] >= 2)<<1|b2(rl[2] >= 2)<<2|b2(rl[3] >= 2)<<3))*4:], i, 2)
				n := m.length(s, 0, rl[i], int(p.Len), bm)
				p = coder.Packet{Kind: coder.Rep0 + coder.Kind(i), Len: uint16(n), Dist: reps[i]}
			}
		} else {
			j := -1
			if s.enc != nil {
				for i, c := range here {
					if c.Dist == p.Dist && int(c.N) >= int(p.Len) {
						j = i
						break
					}
				}
			}
			if s.bit(&m.known[min(last, 3)*12+bm], b2(j < 0)) == 0 {
				last = 0
				i := len(here) - 1
				for u := 0; i > 0; i, u = i-1, u+1 {
					if s.bit(&m.rank[min(u, 7)*12+min(int(here[i].N-here[i-1].N), 11)], b2(j != i)) == 0 {
						break
					}
				}
				n := m.length(s, 1+min(2, len(here)-1-i), int(here[i].N), int(p.Len), dbucket(here[i].Dist))
				p = coder.Packet{Kind: coder.Match, Len: uint16(n), Dist: here[i].Dist}
			} else {
				last++
				st.unknown++
				n := s.tree(m.escLen[:], uint32(p.Len-2)&511, 9) + 2
				slot := s.tree(m.escSlot[coder.LenState(n)][:], coder.Slot(p.Dist), 6)
				d := slot
				if slot >= coder.StartModel {
					base, below := coder.SlotBase(slot)
					d = base + s.direct(p.Dist-base, below)
				}
				p = coder.Packet{Kind: coder.Match, Len: uint16(n), Dist: d}
			}
		}
		put(p, at)
		st.packets++
		switch p.Kind {
		case coder.Literal:
			state = coder.AfterLiteral(state)
		case coder.Match:
			reps = [4]uint32{p.Dist, reps[0], reps[1], reps[2]}
			state = coder.AfterMatch(state)
		case coder.ShortRep:
			state = coder.AfterShortRep(state)
		default:
			i := int(p.Kind - coder.Rep0)
			d := reps[i]
			copy(reps[1:], reps[:i])
			reps[0] = d
			state = coder.AfterRep(state)
		}
		at += int(p.Len)
	}
	return st
}

// length codes n, which is no more than most.
func (m *model) length(s *side, kind, most, n, c int) int {
	if most <= 2 {
		return 2
	}
	if s.bit(&m.full[(kind*12+bucket(most))*12+c], b2(n != most)) == 0 {
		return most
	}
	if most < 18 {
		return most - 1 - int(s.tree(m.less[kind][:], uint32(most-1-n)&15, 4))
	}
	return int(s.tree(m.less[4+kind][:], uint32(n)&511, 9))
}

func main() {
	depth := flag.Int("depth", 1, "how many of a hash chain to look at; -1 to search for nothing")
	base := flag.Bool("base", false, "time the real encoder too")
	dict := flag.Uint("dict", 8<<20, "the dictionary")
	nice := flag.Int("nice", 64, "of the real encoder")
	ls := flag.String("longs", "6", "also the last place with the same first bytes, as many as each of these")
	flag.IntVar(&cut, "cut", 0, "of the real encoder")
	flag.IntVar(&workers, "workers", 0, "of the real encoder")
	flag.Parse()
	for _, x := range strings.FieldsFunc(*ls, func(r rune) bool { return r == ',' }) {
		n, _ := strconv.Atoi(x)
		longs = append(longs, n)
	}
	for i := 0; i+1 < flag.NArg(); i += 2 {
		if err := one(flag.Arg(i), flag.Arg(i+1), *depth, *base, uint32(*dict), *nice); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	}
}

func one(plain, packed string, depth int, base bool, dict uint32, nice int) error {
	data, err := os.ReadFile(plain)
	if err != nil {
		return err
	}
	want, err := os.ReadFile(packed)
	if err != nil {
		return err
	}
	props := coder.Props{LC: 3, LP: 0, PB: 2}
	var ps []coder.Packet
	d := coder.Decoder{Dict: dict, Trace: func(p coder.Packet) { ps = append(ps, p) }}
	d.Reset(props)
	d.SetBytes(want)
	if err := d.Begin(); err != nil {
		return err
	}
	if err := d.Run(len(data) + 1); err != nil {
		return err
	}
	if !bytes.Equal(d.W, data) {
		return fmt.Errorf("%s: not of %s", packed, plain)
	}
	var e coder.RangeEncoder
	e.Init()
	t := time.Now()
	st := walk(data, dict, depth, &side{enc: &e}, ps, func(coder.Packet, int) {})
	e.Flush()
	made := time.Since(t)

	t = time.Now()
	var o coder.Encoder
	o.Out = make([]byte, 0, len(want)+64)
	o.Reset(props)
	o.Init()
	walk(data, dict, depth, decoder(e.Out), nil, func(p coder.Packet, at int) { o.Put(p, data, at, uint32(at)) })
	if d.Ended {
		o.Put(coder.Packet{Kind: coder.End, Len: uint16(d.EndLen), Dist: coder.Marker}, data, len(data), uint32(len(data)))
	}
	o.Flush()
	built := time.Since(t)
	if !bytes.Equal(o.Out, want) {
		return fmt.Errorf("%s: built other bytes", packed)
	}
	t = time.Now()
	type step struct {
		p  coder.Packet
		at int
	}
	ch, back := make(chan []step, 8), make(chan []step, 9)
	for range 9 {
		back <- make([]step, 0, 4096)
	}
	go func() {
		b := <-back
		walk(data, dict, depth, decoder(e.Out), nil, func(p coder.Packet, at int) {
			if b = append(b, step{p, at}); len(b) == cap(b) {
				ch <- b
				b = (<-back)[:0]
			}
		})
		ch <- b
		close(ch)
	}()
	var o3 coder.Encoder
	o3.Out = make([]byte, 0, len(want)+64)
	o3.Reset(props)
	o3.Init()
	for b := range ch {
		for _, x := range b {
			o3.Put(x.p, data, x.at, uint32(x.at))
		}
		back <- b
	}
	if d.Ended {
		o3.Put(coder.Packet{Kind: coder.End, Len: uint16(d.EndLen), Dist: coder.Marker}, data, len(data), uint32(len(data)))
	}
	o3.Flush()
	two := time.Since(t)
	if !bytes.Equal(o3.Out, want) {
		return fmt.Errorf("%s: built other bytes, on two cores", packed)
	}
	t = time.Now()
	var o2 coder.Encoder
	o2.Out = make([]byte, 0, len(want)+64)
	o2.Reset(props)
	o2.Init()
	at := 0
	for _, p := range ps {
		if p.Kind == coder.End {
			break
		}
		o2.Put(p, data, at, uint32(at))
		at += int(p.Len)
	}
	only := time.Since(t)
	mb := float64(len(data)) / 1e6
	fmt.Printf("%-10s depth %3d %9d side %8d = %5.2f%%  packets %d unknown %d  build %5.1f, on 2 cores %5.1f MB/s  make side %5.1f  coding alone %5.1f",
		filepath.Base(packed), depth, len(want), len(e.Out), 100*float64(len(e.Out))/float64(len(want)), st.packets, st.unknown, mb/built.Seconds(), mb/two.Seconds(), mb/made.Seconds(), mb/only.Seconds())
	if base {
		x := lzma.XZ{Release: lzma.XZ5_8_5, Props: lzma.Props{LC: 3, LP: 0, PB: 2}, DictSize: dict, Finder: lzma.BT4, Nice: nice, Depth: cut}
		for _, x.Workers = range []int{0, workers} {
			t = time.Now()
			b, err := x.CompressRaw(context.Background(), nil, data, d.Ended)
			if err != nil {
				return err
			}
			fmt.Printf("  encoder, %d ahead %4.1f MB/s same %v", x.Workers, mb/time.Since(t).Seconds(), bytes.Equal(b, want))
		}
	}
	fmt.Println()
	return nil
}

// chain adds to list what is longer than best of the last depth places from c on.
func chain(data []byte, prev []uint32, pos int, c, dict uint32, depth, limit, best int, list []coder.Pair) []coder.Pair {
	now := uint32(pos + 1)
	for ; depth > 0 && c != 0 && now-c <= dict; depth-- {
		j := int(c) - 1
		c = prev[j]
		if data[j+best] != data[pos+best] {
			continue
		}
		if n := same(data, j, pos, limit); n > best {
			best = n
			list = append(list, coder.Pair{N: uint32(n), Dist: uint32(pos - j - 1)})
			if n == limit {
				break
			}
		}
	}
	return list
}
