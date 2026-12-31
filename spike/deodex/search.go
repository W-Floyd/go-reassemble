package main

import (
	"fmt"
	"hash/crc32"
	"slices"
	"sync"
	"sync/atomic"
)

// The CRC-32 is linear, and the Adler-32 it covers a sum, so what a change of a few bytes does to
// each is known without reading the file: each combination of picks takes a few operations.

const adlerMod = 65521

// mulCRC is a*b modulo the CRC-32's polynomial, bits reversed.
func mulCRC(a, b uint32) uint32 {
	var p uint32
	for m := uint32(1 << 31); m != 0; m >>= 1 {
		if a&m != 0 {
			p ^= b
		}
		if b&1 != 0 {
			b = b>>1 ^ crc32.IEEE
		} else {
			b >>= 1
		}
	}
	return p
}

// zeros is x^(8n), what n bytes after a change do to it.
func zeros(n uint32) uint32 {
	p, q := uint32(1<<31), uint32(1<<23)
	for ; n > 0; n >>= 1 {
		if n&1 != 0 {
			p = mulCRC(p, q)
		}
		q = mulCRC(q, q)
	}
	return p
}

// rawCRC is the CRC-32 of b with nothing before it and no inversion.
func rawCRC(b []byte) uint32 {
	var c uint32
	for _, v := range b {
		c = crc32.IEEETable[byte(c)^v] ^ c>>8
	}
	return c
}

type flip struct {
	sites []int
	to    []int
	crc   uint32
	a, b  uint32
	odd   int // how unlikely it is
	text  string
}

type searcher struct {
	want, crc uint32
	a, b      uint32
	old       [4]byte
	head      [4][256]uint32
}

func (r *result) searcher() *searcher {
	s := &searcher{want: r.x.crc, crc: crc32.ChecksumIEEE(r.out)}
	v := le.Uint32(r.out[8:])
	s.a, s.b = v&0xffff, v>>16
	copy(s.old[:], r.out[8:12])
	z := zeros(uint32(len(r.out) - 12))
	for i := range s.head {
		for v := range 256 {
			var x [4]byte
			x[i] = byte(v)
			s.head[i][v] = mulCRC(z, rawCRC(x[:]))
		}
	}
	return s
}

func (s *searcher) hit(crc, a, b uint32) bool {
	a, b = (s.a+a)%adlerMod, (s.b+b)%adlerMod
	return s.crc^crc^s.head[0][s.old[0]^byte(a)]^s.head[1][s.old[1]^byte(a>>8)]^s.head[2][s.old[2]^byte(b)]^s.head[3][s.old[3]^byte(b>>8)] == s.want
}

// bytesOf is the instruction's first four bytes if its pick is k.
func (r *result) bytesOf(x *site, k int) (v [4]byte) {
	copy(v[:], r.out[x.at:])
	id := x.cands[k].id
	if x.op >= 0xf2 && x.op <= 0xf7 {
		base := 0x52
		if x.op >= 0xf5 {
			base = 0x59
		}
		v[0] = byte(base + width(r.n.d.fields[id].typ))
	}
	le.PutUint16(v[2:], uint16(id))
	return v
}

// odd is how unlikely it is that x's pick is wrong.
func (x *site) odd() int {
	switch {
	case x.why == "untyped":
		return 0
	case x.hasAlt, x.why == "nearest", x.why == "declared":
		return 1
	case x.fresh:
		return 2
	case x.why == "local":
		return 5
	case x.op < 0xf8:
		return 4
	}
	return 3
}

func (r *result) flips() (out []flip) {
	n := r.n
	size := uint32(len(r.out))
	type gk struct {
		in    uint32
		group int
		to    uint32
	}
	groups := map[gk]*flip{}
	var order []gk
	for i := range n.sites {
		x := &n.sites[i]
		if len(x.cands) < 2 {
			continue
		}
		var o [4]byte
		copy(o[:], r.out[x.at:])
		z := zeros(size - x.at - 4)
		for k := range x.cands {
			if k == x.pick {
				continue
			}
			v := r.bytesOf(x, k)
			f := flip{sites: []int{i}, to: []int{k}, odd: x.odd()}
			var d [4]byte
			for j := range v {
				d[j] = v[j] ^ o[j]
				df := (uint32(v[j]) + adlerMod - uint32(o[j])) % adlerMod
				f.a = (f.a + df) % adlerMod
				f.b = uint32((uint64(f.b) + uint64(df)*uint64(size-x.at-uint32(j))) % adlerMod)
			}
			f.crc = mulCRC(z, rawCRC(d[:]))
			out = append(out, f)
			c, p := x.cands[k].class, x.cands[x.pick].class
			if c == nil {
				continue
			}
			g := gk{x.in, x.group, uint32(n.typ(c.name))}
			_ = p
			if groups[g] == nil {
				groups[g] = &flip{odd: x.odd()}
				order = append(order, g)
			}
			h := groups[g]
			h.sites, h.to = append(h.sites, i), append(h.to, k)
			h.crc ^= f.crc
			h.a, h.b = (h.a+f.a)%adlerMod, (h.b+f.b)%adlerMod
		}
	}
	for _, g := range order {
		if h := groups[g]; len(h.sites) > 1 {
			out = append(out, *h)
		}
	}
	slices.SortStableFunc(out, func(a, b flip) int { return a.odd - b.odd })
	return out
}

func (r *result) try(fs []flip) bool {
	var undo []int
	for k, f := range fs {
		for i, s := range f.sites {
			undo = append(undo, s, r.n.sites[s].pick)
			if i == 0 {
				fs[k].text = r.say(&r.n.sites[s], f.to[i])
			}
			r.n.sites[s].pick = f.to[i]
		}
	}
	if r.finish(); r.exact {
		return true
	}
	for i := len(undo) - 2; i >= 0; i -= 2 {
		r.n.sites[undo[i]].pick = undo[i+1]
	}
	r.finish()
	return false
}

// budget is how many combinations of each number of flips a search tries.
const budget = 4e8

// search looks for the few picks that are wrong: first what gives each unused method a use, then
// more, the likelier the deeper.
func (r *result) search() (found []flip, tried int) {
	fs := r.flips()
	s := r.searcher()
	covers := map[uint32][]int{}
	idle := map[uint32]bool{}
	for _, id := range r.idle {
		idle[id] = true
	}
	for i, f := range fs {
		seen := map[uint32]bool{}
		for j, x := range f.sites {
			id := r.n.sites[x].cands[f.to[j]].id
			if r.n.sites[x].method() && idle[id] && !seen[id] {
				seen[id] = true
				covers[id] = append(covers[id], i)
			}
		}
	}
	bases := [][]int{nil}
	for _, id := range r.idle {
		if len(covers[id]) == 0 || len(bases)*len(covers[id]) > 5000 {
			continue
		}
		var next [][]int
	base:
		for _, b := range bases {
			for _, i := range b {
				if slices.Contains(covers[id], i) {
					next = append(next, b)
					continue base
				}
			}
			for _, i := range covers[id] {
				if !clash(fs, b, i) {
					next = append(next, append(slices.Clone(b), i))
				}
			}
		}
		bases = next
	}
	n := len(fs)
	hits := make(chan []int, 100)
	var stop atomic.Bool
	go func() {
		defer close(hits)
		for k := range 7 {
			m := n
			for k > 0 && choose(m, k)*float64(len(bases)) > budget {
				m -= 1 + m/50
			}
			if m < k {
				continue
			}
			var wg sync.WaitGroup
			sem := make(chan bool, 4)
			for _, b := range bases {
				var c, x, y uint32
				for _, i := range b {
					c, x, y = c^fs[i].crc, x+fs[i].a, y+fs[i].b
				}
				if k == 0 {
					if s.hit(c, x, y) {
						hits <- b
					}
					continue
				}
				for i := range m {
					wg.Add(1)
					sem <- true
					go func() {
						defer func() { <-sem; wg.Done() }()
						f := &fs[i]
						s.walk(fs[:m], append(slices.Clone(b), i), k-1, c^f.crc, x+f.a, y+f.b, hits, &stop)
					}()
					if stop.Load() {
						break
					}
				}
			}
			wg.Wait()
			if stop.Load() {
				return
			}
		}
	}()
	for h := range hits {
		if found != nil {
			continue
		}
		var x []flip
		for i, k := range h {
			if clash(fs, h[:i], k) {
				x = nil
				break
			}
			x = append(x, fs[k])
		}
		if x != nil && r.try(x) {
			found = x
			stop.Store(true)
		}
	}
	return found, n
}

// clash reports whether fs[i] changes a site one of b does.
func clash(fs []flip, b []int, i int) bool {
	for _, j := range b {
		for _, s := range fs[j].sites {
			if slices.Contains(fs[i].sites, s) {
				return true
			}
		}
	}
	return false
}

func choose(n, k int) float64 {
	c := 1.0
	for i := range k {
		c = c * float64(n-i) / float64(i+1)
	}
	return c
}

// walk tries each k more of fs after the last of at.
func (s *searcher) walk(fs []flip, at []int, k int, c, a, b uint32, hits chan []int, stop *atomic.Bool) {
	if k == 0 {
		if s.hit(c, a, b) {
			hits <- slices.Clone(at)
		}
		return
	}
	if stop.Load() {
		return
	}
	for i := at[len(at)-1] + 1; i < len(fs); i++ {
		f := &fs[i]
		if k == 1 {
			if s.hit(c^f.crc, a+f.a, b+f.b) {
				hits <- append(slices.Clone(at), i)
			}
			continue
		}
		s.walk(fs, append(at, i), k-1, c^f.crc, a+f.a, b+f.b, hits, stop)
	}
}

func (r *result) say(x *site, k int) string {
	name := func(i int) string {
		id := x.cands[i].id
		if x.op >= 0xf2 && x.op <= 0xf7 {
			f := r.n.d.fields[id]
			return f.class + f.name
		}
		return r.n.d.methods[id].class
	}
	m := r.n.d.methods[x.in]
	c := x.cands[k].id
	what := ""
	if x.op >= 0xf8 {
		what = r.n.d.methods[c].key()
	}
	return fmt.Sprintf("%#x op %x in %s%s: %s of %s local %q why %s: picked %s, was %s", x.at, x.op, m.class, m.name, what, x.recv, x.local, x.why, name(x.pick), name(k))
}
