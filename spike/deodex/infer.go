package main

import (
	"slices"
	"strings"
)

const object = "Ljava/lang/Object;"

// Types of a register: these, and from firstRef on a class, an interface or an array.
const (
	unset = iota
	null  // or a zero, or what is not known yet
	other
	firstRef
)

// reg is a register's type and the value in it: the instruction that made it, a parameter, or
// where several met.
type reg struct{ t, v int }

type typ struct {
	name string
	c    *class // nil for an array, and for a class not on the class path
}

type cand struct {
	id    uint32
	class *class // Object for an array's
	array string
}

type site struct {
	at     uint32 // offset of the instruction in the file
	op     int
	cands  []cand
	pick   int
	why    string
	recv   string
	local  string
	in     uint32 // method
	val    int    // the receiver
	alt    int    // the pick that fits the variable's other uses
	hasAlt bool
	fresh  bool // the variable holds what a new-instance here made
	group  int  // of sites whose receiver is one variable
}

type inference struct {
	d       *dexFile
	w       *world
	types   []typ
	ids     map[string]int
	merges  map[[2]int]int
	virt    map[int][]cand
	fields  map[[2]int][]cand // offset and kind
	object  *class
	sites   []site
	patches []patch
	used    map[uint32]bool // methods other instructions refer to
	usedF   map[uint32]bool
	noted   int // sites of the method being read
}

type patch struct {
	at uint32
	v  uint16
}

func kindOf(t string) int {
	switch t[0] {
	case 'J', 'D':
		return 1
	case 'L', '[':
		return 2
	}
	return 0
}

func newInference(d *dexFile, w *world) *inference {
	n := &inference{d: d, w: w, types: make([]typ, firstRef), ids: map[string]int{}, merges: map[[2]int]int{},
		virt: map[int][]cand{}, fields: map[[2]int][]cand{}, used: map[uint32]bool{}, usedF: map[uint32]bool{}}
	n.object = w.find(object)
	for i, m := range d.methods {
		c, array := w.find(m.class), ""
		if m.class[0] == '[' {
			c, array = n.object, m.class
		}
		if c == nil || c.iface {
			continue
		}
		if v, ok := c.method(m.key()); ok {
			n.virt[v] = append(n.virt[v], cand{uint32(i), c, array})
		}
	}
	for i, f := range d.fields {
		if c := w.find(f.class); c != nil && !c.iface {
			if o, ok := c.field(f.name + ":" + f.typ); ok {
				k := [2]int{o, kindOf(f.typ)}
				n.fields[k] = append(n.fields[k], cand{uint32(i), c, ""})
			}
		}
	}
	return n
}

func (n *inference) typ(name string) int {
	if k := name[0]; k != 'L' && k != '[' {
		return other
	}
	i, ok := n.ids[name]
	if !ok {
		i = len(n.types)
		n.ids[name] = i
		n.types = append(n.types, typ{name, n.w.find(name)})
	}
	return i
}

func (n *inference) merge(a, b int) int {
	switch {
	case a == b || b == unset:
		return a
	case a == unset:
		return b
	case a == other || b == other:
		return other
	case a == null:
		return b
	case b == null:
		return a
	}
	if a > b {
		a, b = b, a
	}
	if m, ok := n.merges[[2]int{a, b}]; ok {
		return m
	}
	x, y := n.types[a], n.types[b]
	m := object
	if x.name[0] == '[' && y.name[0] == '[' {
		if e, f := n.typ(x.name[1:]), n.typ(y.name[1:]); e >= firstRef && f >= firstRef {
			m = "[" + n.types[n.merge(e, f)].name
		}
	} else if x.c != nil && y.c != nil && !x.c.iface && !y.c.iface {
		for c := x.c; c != nil; c = c.super {
			if y.c.under(c) {
				m = c.name
				break
			}
		}
	}
	r := n.typ(m)
	n.merges[[2]int{a, b}] = r
	return r
}

// fits is those of cands a register of type t may be used as.
func (n *inference) fits(cands []cand, t int) []cand {
	if t < firstRef {
		return cands
	}
	r := n.types[t]
	var out []cand
	for _, c := range cands {
		switch {
		case c.array != "":
			if c.array == r.name {
				out = append(out, c)
			}
		case c.class == n.object, r.c != nil && r.c.under(c.class):
			out = append(out, c)
		}
	}
	return out
}

func ret(proto string) string { return proto[strings.LastIndexByte(proto, ')')+1:] }

func unitsOf(op uint16) int {
	switch o := op & 0xff; {
	case o == 0x18:
		return 5
	case o == 0x03, o == 0x06, o == 0x09, o == 0x14, o == 0x17, o == 0x1b, o >= 0x24 && o <= 0x26, o >= 0x2a && o <= 0x2c,
		o >= 0x6e && o <= 0x78, o >= 0xee && o <= 0xf0, o >= 0xf8 && o <= 0xfb:
		return 3
	case o == 0x02, o == 0x05, o == 0x08, o == 0x13, o == 0x15, o == 0x16, o == 0x19, o == 0x1a, o == 0x1c, o == 0x1f, o == 0x20,
		o == 0x22, o == 0x23, o == 0x29, o >= 0x2d && o <= 0x3d, o >= 0x44 && o <= 0x6d, o >= 0x90 && o <= 0xaf,
		o >= 0xd0 && o <= 0xeb, o == 0xed, o >= 0xf2 && o <= 0xf7, o >= 0xfc && o <= 0xfe:
		return 2
	}
	return 1
}

// next is the length of what is at i, an instruction or the data of one.
func next(u []uint16, i int) int {
	switch u[i] {
	case 0x100:
		return 4 + 2*int(u[i+1])
	case 0x200:
		return 2 + 4*int(u[i+1])
	case 0x300:
		return 4 + (int(u[i+1])*(int(u[i+2])|int(u[i+3])<<16)+1)/2
	}
	return unitsOf(u[i])
}

func canThrow(op int) bool {
	switch {
	case op <= 0x19, op >= 0x28 && op <= 0x43, op >= 0x7b && op <= 0x92, op >= 0xb0 && op <= 0xb2:
		return op >= 0x0f && op <= 0x11
	case op >= 0x95 && op <= 0x9d, op >= 0xa0 && op <= 0xaf, op >= 0xb5 && op <= 0xbd, op >= 0xc0 && op <= 0xd2,
		op >= 0xd5 && op <= 0xda, op >= 0xdd && op <= 0xe2:
		return false
	}
	return true
}

type try struct {
	from, to int
	h        []handler
}
type handler struct {
	typ string
	at  int
}

var volatiles = map[int]int{0xe3: 0x52, 0xe4: 0x59, 0xe5: 0x60, 0xe6: 0x67, 0xe7: 0x52, 0xe8: 0x52, 0xe9: 0x59, 0xea: 0x60, 0xeb: 0x67,
	0xfc: 0x59, 0xfd: 0x60, 0xfe: 0x67}

// width is what a field instruction of this type adds to the first of its kind.
func width(t string) int {
	switch t[0] {
	case 'J', 'D':
		return 1
	case 'L', '[':
		return 2
	case 'Z':
		return 3
	case 'B':
		return 4
	case 'C':
		return 5
	case 'S':
		return 6
	}
	return 0
}

func (n *inference) method(m classMember, cls *classDef) {
	d, b, off := n.d, n.d.b, m.code
	nregs, nins, ntries := int(d.u16(off)), int(d.u16(off+2)), d.u16(off+6)
	size := d.u32(off + 12)
	u := make([]uint16, size)
	for i := range u {
		u[i] = uint16(d.u16(off + 16 + 2*uint32(i)))
	}
	var tries []try
	if ntries > 0 {
		t := off + 16 + 2*(size+size&1)
		hs := t + 8*ntries
		for i := range ntries {
			e := t + 8*i
			o := hs + d.u16(e+6)
			tr := try{from: int(d.u32(e)), to: int(d.u32(e) + d.u16(e+4))}
			c := int32(uleb(b, &o)<<25) >> 25 // sleb of a count: a byte, or as good as
			k := c
			if k < 0 {
				k = -k
			}
			for range k {
				ty := d.types[uleb(b, &o)]
				tr.h = append(tr.h, handler{ty, int(uleb(b, &o))})
			}
			if c <= 0 {
				tr.h = append(tr.h, handler{"Ljava/lang/Throwable;", int(uleb(b, &o))})
			}
			tries = append(tries, tr)
		}
	}
	caught := map[int]int{}
	for _, t := range tries {
		for _, h := range t.h {
			caught[h.at] = n.merge(caught[h.at], n.typ(h.typ))
		}
	}
	start := make([]reg, nregs)
	for i := range start {
		start[i] = reg{other, -1 - i}
	}
	r := nregs - nins
	if m.access&accStatic == 0 {
		start[r].t = n.typ(cls.name)
		r++
	}
	for _, p := range d.params[d.mproto[m.id]] {
		start[r].t = n.typ(p)
		r++
		if kindOf(p) == 1 {
			r++
		}
	}
	states := make([][]reg, size+1)
	met := map[int]map[int]bool{} // the values that met in one
	leader := make([]bool, size+1)
	branch := func(i int) (to []int, falls bool) {
		switch op := u[i] & 0xff; {
		case op >= 0x0e && op <= 0x11, op == 0x27, op == 0xf1:
			return nil, false
		case op == 0x28:
			return []int{i + int(int8(u[i]>>8))}, false
		case op == 0x29:
			return []int{i + int(int16(u[i+1]))}, false
		case op == 0x2a:
			return []int{i + int(int32(uint32(u[i+1])|uint32(u[i+2])<<16))}, false
		case op == 0x2b || op == 0x2c:
			p := i + int(int32(uint32(u[i+1])|uint32(u[i+2])<<16))
			k, o := int(u[p+1]), p+4
			if op == 0x2c {
				o = p + 2 + 2*k
			}
			for j := range k {
				to = append(to, i+int(int32(uint32(u[o+2*j])|uint32(u[o+2*j+1])<<16)))
			}
			return to, true
		case op >= 0x32 && op <= 0x3d:
			return []int{i + int(int16(u[i+1]))}, true
		}
		return nil, true
	}
	data := func(i int) bool { return u[i] == 0x100 || u[i] == 0x200 || u[i] == 0x300 }
	for i := 0; i < len(u); i += next(u, i) {
		if data(i) {
			continue
		}
		to, _ := branch(i)
		for _, t := range to {
			leader[t] = true
		}
	}
	for h := range caught {
		leader[h] = true
	}
	var work []int
	flow := func(at int, s []reg) {
		if states[at] == nil {
			states[at] = slices.Clone(s)
			work = append(work, at)
			return
		}
		ch := false
		for i, o := range states[at] {
			w := reg{n.merge(o.t, s[i].t), o.v}
			if phi := int(size) + 1 + at*nregs + i; w.t == other {
				w.v = 0
			} else if o.v != s[i].v {
				if met[phi] == nil {
					met[phi] = map[int]bool{}
				}
				if o.v != phi {
					met[phi][o.v] = true
				}
				if s[i].v != phi {
					met[phi][s[i].v] = true
				}
				w.v = phi
			}
			if w != o {
				states[at][i], ch = w, true
			}
		}
		if ch {
			work = append(work, at)
		}
	}
	locals := d.locals(d.u32(off+8), size)
	localAt := func(r, pc int) string {
		for _, l := range locals {
			if l.reg == uint32(r) && uint32(pc) >= l.from && uint32(pc) < l.to {
				return l.typ
			}
		}
		return ""
	}
	seen := make([]bool, size)
	// run goes from at to the next leader. With final, it notes what each instruction was.
	run := func(at int, final bool) {
		s := slices.Clone(states[at])
		result := other
		for i := at; i < len(u); {
			if i != at && leader[i] {
				if !final {
					flow(i, s)
				}
				return
			}
			op, a := int(u[i]&0xff), int(u[i]>>8)
			lo, hi := a&15, a>>4
			ln := unitsOf(u[i])
			if canThrow(op) && !final {
				for _, t := range tries {
					if i >= t.from && i < t.to {
						for _, h := range t.h {
							flow(h.at, s)
						}
					}
				}
			}
			if final {
				if seen[i] {
					return
				}
				seen[i] = true
				n.note(op, i, u, s, off+16+2*uint32(i), m.id, cls, localAt)
			}
			set := func(r, t int) { s[r] = reg{t, i + 1} }
			wide := func(r int) { s[r], s[r+1] = reg{other, 0}, reg{other, 0} }
			fieldType := func(kind, r, o int) int {
				if kind != 2 {
					return other
				}
				t := s[r].t
				if t >= firstRef && n.types[t].c != nil {
					if f := n.types[t].c.fieldAt(o); f != "" {
						return n.typ(f)
					}
				}
				return null
			}
			switch {
			case op == 0x01 || op == 0x07:
				s[lo] = s[hi]
			case op == 0x02 || op == 0x08:
				s[a] = s[u[i+1]]
			case op == 0x03 || op == 0x09:
				s[u[i+1]] = s[u[i+2]]
			case op == 0x04:
				wide(lo)
			case op == 0x05, op == 0x0b, op >= 0x16 && op <= 0x19, op == 0x45, op == 0x61, op == 0xea:
				wide(a)
			case op == 0x06:
				wide(int(u[i+1]))
			case op == 0x0a:
				set(a, other)
			case op == 0x0c:
				set(a, result)
			case op == 0x0d:
				t := caught[i]
				if t == unset {
					t = n.typ("Ljava/lang/Throwable;")
				}
				set(a, t)
			case op == 0x12:
				if hi == 0 {
					set(lo, null)
				} else {
					set(lo, other)
				}
			case op == 0x13:
				if u[i+1] == 0 {
					set(a, null)
				} else {
					set(a, other)
				}
			case op == 0x14:
				set(a, other)
			case op == 0x15:
				set(a, other)
			case op == 0x1a, op == 0x1b:
				set(a, n.typ("Ljava/lang/String;"))
			case op == 0x1c:
				set(a, n.typ("Ljava/lang/Class;"))
			case op == 0x1f, op == 0x22:
				set(a, n.typ(d.types[u[i+1]]))
			case op == 0x20, op == 0x21:
				set(lo, other)
			case op == 0x23:
				set(lo, n.typ(d.types[u[i+1]]))
			case op == 0x24, op == 0x25:
				result = n.typ(d.types[u[i+1]])
			case op >= 0x2d && op <= 0x31, op == 0x44, op >= 0x47 && op <= 0x4a:
				set(a, other)
			case op == 0x46:
				t := s[u[i+1]&0xff].t
				if t >= firstRef {
					if e := n.types[t].name; e[0] == '[' {
						t = n.typ(e[1:])
					} else {
						t = null
					}
				}
				set(a, t)
			case op == 0x53, op == 0xe8, op == 0xf3:
				wide(lo)
			case op == 0x54, op == 0xe7:
				set(lo, n.typ(d.fields[u[i+1]].typ))
			case op >= 0x52 && op <= 0x58, op == 0xe3, op == 0xf2:
				set(lo, other)
			case op == 0xf4:
				set(lo, fieldType(2, hi, int(u[i+1])))
			case op == 0x62, op == 0xfd:
				set(a, n.typ(d.fields[u[i+1]].typ))
			case op >= 0x60 && op <= 0x66, op == 0xe5:
				set(a, other)
			case op >= 0x6e && op <= 0x78 && op != 0x73:
				result = n.typ(ret(d.methods[u[i+1]].typ))
			case op == 0xee, op == 0xef, op == 0xf0:
				result = other
			case op >= 0xf8 && op <= 0xfb:
				result = null
				t := s[recvReg(op, u, i)].t
				if op >= 0xfa && t >= firstRef {
					t = n.typ(cls.super)
				}
				if t >= firstRef {
					c := n.types[t].c
					if c == nil || c.iface {
						c = n.object
					}
					if v := int(u[i+1]); v < len(c.vtable) {
						result = n.typ(ret(c.vtable[v].key))
					}
				}
			case op >= 0x7b && op <= 0x8f:
				switch op {
				case 0x7d, 0x7e, 0x80, 0x81, 0x83, 0x86, 0x88, 0x89, 0x8b:
					wide(lo)
				default:
					set(lo, other)
				}
			case op >= 0x90 && op <= 0xaf:
				if op >= 0x9b && op <= 0xa5 || op >= 0xab {
					wide(a)
				} else {
					set(a, other)
				}
			case op >= 0xb0 && op <= 0xcf:
				if op >= 0xbb && op <= 0xc5 || op >= 0xcb {
					wide(lo)
				} else {
					set(lo, other)
				}
			case op >= 0xd0 && op <= 0xd7:
				set(lo, other)
			case op >= 0xd8 && op <= 0xe2:
				set(a, other)
			}
			to, falls := branch(i)
			if !final {
				for _, t := range to {
					flow(t, s)
				}
			}
			if !falls {
				return
			}
			i += ln
		}
	}
	leader[0] = true
	flow(0, start)
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		run(at, false)
	}
	for at := range states {
		if states[at] != nil {
			run(at, true)
		}
	}
	first := len(n.sites) - n.noted
	n.noted = 0
	defer func() {
		made := map[int]bool{}
		for i := 0; i < len(u); i += next(u, i) {
			if u[i]&0xff == 0x22 {
				made[i+1] = true
			}
		}
		n.declared(n.sites[first:], met, made)
	}()
	// What is never reached has no types.
	blank := make([]reg, nregs)
	for i := 0; i < len(u); i += next(u, i) {
		if !data(i) && !seen[i] {
			n.note(int(u[i]&0xff), i, u, blank, off+16+2*uint32(i), m.id, cls, localAt)
		}
	}
}

func recvReg(op int, u []uint16, i int) int {
	if op&1 == 0 {
		return int(u[i+2] & 15)
	}
	return int(u[i+2])
}

var inlines = []string{"Lorg/apache/harmony/dalvik/NativeTestTarget;emptyInlineMethod()V", "Ljava/lang/String;charAt(I)C",
	"Ljava/lang/String;compareTo(Ljava/lang/String;)I", "Ljava/lang/String;equals(Ljava/lang/Object;)Z", "Ljava/lang/String;fastIndexOf(II)I",
	"Ljava/lang/String;isEmpty()Z", "Ljava/lang/String;length()I", "Ljava/lang/Math;abs(I)I", "Ljava/lang/Math;abs(J)J",
	"Ljava/lang/Math;abs(F)F", "Ljava/lang/Math;abs(D)D", "Ljava/lang/Math;min(II)I", "Ljava/lang/Math;max(II)I", "Ljava/lang/Math;sqrt(D)D",
	"Ljava/lang/Math;cos(D)D", "Ljava/lang/Math;sin(D)D", "Ljava/lang/Float;floatToIntBits(F)I", "Ljava/lang/Float;floatToRawIntBits(F)I",
	"Ljava/lang/Float;intBitsToFloat(I)F", "Ljava/lang/Double;doubleToLongBits(D)J", "Ljava/lang/Double;doubleToRawLongBits(D)J",
	"Ljava/lang/Double;longBitsToDouble(J)D", "Ljava/lang/StrictMath;abs(I)I", "Ljava/lang/StrictMath;abs(J)J", "Ljava/lang/StrictMath;abs(F)F",
	"Ljava/lang/StrictMath;abs(D)D", "Ljava/lang/StrictMath;min(II)I", "Ljava/lang/StrictMath;max(II)I", "Ljava/lang/StrictMath;sqrt(D)D"}

// note takes down what the instruction at i was, before s holds what it gives.
func (n *inference) note(op, i int, u []uint16, s []reg, at, in uint32, cls *classDef, localAt func(r, pc int) string) {
	hi := u[i] & 0xff00
	put := func(o uint32, v uint16) { n.patches = append(n.patches, patch{at + 2*o, v}) }
	if base, ok := volatiles[op]; ok {
		put(0, hi|uint16(base+width(n.d.fields[u[i+1]].typ)))
		n.usedF[uint32(u[i+1])] = true
		return
	}
	add := func(cands []cand, r int, t int) {
		x := site{at: at, op: op, cands: cands, pick: -1, in: in, local: localAt(r, i)}
		if r >= 0 {
			x.val = s[r].v
		}
		n.noted++
		if t >= firstRef {
			x.recv = n.types[t].name
		}
		x.choose()
		n.sites = append(n.sites, x)
	}
	switch {
	case op >= 0x52 && op <= 0x6d:
		n.usedF[uint32(u[i+1])] = true
	case op >= 0x6e && op <= 0x78 && op != 0x73:
		n.used[uint32(u[i+1])] = true
	case op == 0xf1:
		put(0, 0x0e)
	case op == 0xf0:
		n.used[uint32(u[i+1])] = true
		if u[i+2] < 16 {
			put(0, 0x1070)
		} else {
			put(0, 0x0176)
		}
	case op == 0xee || op == 0xef:
		v := int(u[i+1])
		o := uint16(0x71)
		if v >= 1 && v <= 6 {
			o = 0x6e
		}
		if v == 4 {
			o = 0x70
		}
		if op == 0xef {
			o += 6
		}
		n.noted++
		x := site{at: at, op: op, pick: -1, in: in}
		for id, m := range n.d.methods {
			if v < len(inlines) && len(m.class)+len(m.name)+len(m.typ) == len(inlines[v]) && m.class+m.key() == inlines[v] {
				x.cands = append(x.cands, cand{id: uint32(id)})
			}
		}
		x.choose()
		put(0, hi|o)
		n.sites = append(n.sites, x)
	case op >= 0xf2 && op <= 0xf7:
		t := s[hi>>12].t
		c := n.fits(n.fields[[2]int{int(u[i+1]), (op - 0xf2) % 3}], t)
		add(c, int(hi>>12), t)
	case op == 0xf8 || op == 0xf9:
		r := recvReg(op, u, i)
		put(0, hi|uint16([]int{0x6e, 0x74}[op-0xf8]))
		add(n.shaped(n.fits(n.virt[int(u[i+1])], s[r].t), op, u, i, s), r, s[r].t)
	case op == 0xfa || op == 0xfb:
		put(0, hi|uint16([]int{0x6f, 0x75}[op-0xfa]))
		add(n.fits(n.virt[int(u[i+1])], n.typ(cls.super)), -1, n.typ(cls.super))
	}
}

func (x *site) choose() {
	switch len(x.cands) {
	case 0:
		x.why = "none"
		return
	case 1:
		x.pick, x.why = 0, "only"
		return
	}
	name := func(c cand) string {
		if c.array != "" {
			return c.array
		}
		return c.class.name
	}
	for i, c := range x.cands {
		if x.local != "" && name(c) == x.local {
			x.pick, x.why = i, "local"
			return
		}
	}
	for i, c := range x.cands {
		if name(c) == x.recv {
			x.pick, x.why = i, "type"
			return
		}
	}
	for i, c := range x.cands {
		if x.pick < 0 || c.class.depth > x.cands[x.pick].class.depth {
			x.pick = i
		}
	}
	if x.why = "nearest"; x.recv == "" {
		x.why = "untyped"
	}
}

// shaped is those of cands that take as many registers as the instruction gives, of such types.
func (n *inference) shaped(cands []cand, op int, u []uint16, i int, s []reg) []cand {
	if len(cands) < 2 {
		return cands
	}
	var regs []int
	if op&1 == 0 {
		w := uint32(u[i+2]) | uint32(u[i]>>8&15)<<16
		for k := range int(u[i] >> 12) {
			regs = append(regs, int(w>>(4*k)&15))
		}
	} else {
		for k := range int(u[i] >> 8) {
			regs = append(regs, int(u[i+2])+k)
		}
	}
	var out []cand
next:
	for _, c := range cands {
		k := 1
		for _, p := range n.d.params[n.d.mproto[c.id]] {
			if k >= len(regs) {
				continue next
			}
			t := s[regs[k]].t
			if kindOf(p) == 2 {
				if t == other {
					continue next
				}
				if t >= firstRef {
					want, have := n.w.find(p), n.types[t].c
					if want != nil && have != nil && !want.iface && !have.iface && !have.under(want) {
						continue next
					}
				}
			} else if t >= firstRef {
				continue next
			}
			if k++; kindOf(p) == 1 {
				k++
			}
		}
		if k == len(regs) {
			out = append(out, c)
		}
	}
	return out
}

// through is the class a compiler names in a call or field access through a variable of class t:
// t, or Object if that is where the method is.
func (n *inference) through(x *site, t *class) *class {
	if x.op < 0xf8 {
		return t
	}
	if v, ok := t.method(n.d.methods[x.cands[0].id].key()); ok && v < len(t.vtable) && t.vtable[v].class == n.object {
		return n.object
	}
	return t
}

// under is x's candidate if its receiver is declared as t, or -1.
func (n *inference) under(x *site, t *class) int {
	t = n.through(x, t)
	for i, c := range x.cands {
		if c.class == t && c.array == "" {
			return i
		}
	}
	return -1
}

// declared picks what fits one declared type for each variable, the furthest down that does.
func (n *inference) declared(sites []site, met map[int]map[int]bool, made map[int]bool) {
	up := map[int]int{}
	var root func(int) int
	root = func(v int) int {
		if p, ok := up[v]; ok && p != v {
			up[v] = root(p)
			return up[v]
		}
		return v
	}
	var join func(v int, seen map[int]bool)
	join = func(v int, seen map[int]bool) {
		if seen[v] {
			return
		}
		seen[v] = true
		for o := range met[v] {
			up[root(o)] = root(v)
			join(o, seen)
		}
	}
	for _, x := range sites {
		if x.val != 0 {
			join(x.val, map[int]bool{})
		}
	}
	fresh := map[int]bool{}
	for v := range made {
		fresh[root(v)] = true
	}
	groups := map[int][]*site{}
	for i := range sites {
		if x := &sites[i]; x.val != 0 && len(x.cands) > 0 {
			v := root(x.val)
			x.group, x.fresh = v, fresh[v]
			groups[v] = append(groups[v], x)
		}
	}
	for _, g := range groups {
		tries := map[*class]bool{}
		for _, x := range g {
			for _, c := range x.cands {
				if c.array != "" {
					clear(tries)
					break
				}
				tries[c.class] = true
			}
		}
		var best *class
		for t := range tries {
			ok := true
			for _, x := range g {
				ok = ok && n.under(x, t) >= 0
			}
			if ok && (best == nil || t.depth > best.depth || t.depth == best.depth && t.name < best.name) {
				best = t
			}
		}
		if best == nil {
			continue
		}
		for _, x := range g {
			if k := n.under(x, best); k != x.pick && x.why != "local" {
				x.alt, x.hasAlt = k, true
			}
		}
	}
}

func (x *site) method() bool { return x.op == 0xee || x.op == 0xef || x.op >= 0xf8 }

// settle takes the alternatives that leave no method without a use, and then gives each that has
// none the one variable that could be using it. A compiler lists only what is referred to.
func (n *inference) settle() {
	uses := map[uint32]int{}
	type gk struct {
		in    uint32
		group int
	}
	groups := map[gk][]*site{}
	var order []gk
	for i := range n.sites {
		x := &n.sites[i]
		if x.pick >= 0 && x.method() {
			uses[x.cands[x.pick].id]++
		}
		if x.val != 0 && len(x.cands) > 0 {
			k := gk{x.in, x.group}
			if groups[k] == nil {
				order = append(order, k)
			}
			groups[k] = append(groups[k], x)
		}
	}
	// set moves sites to the picks to gives, if all that loses a use has another.
	set := func(g []*site, to func(*site) int, why string) bool {
		diff := map[uint32]int{}
		for _, x := range g {
			if k := to(x); k >= 0 && k != x.pick && x.method() {
				diff[x.cands[x.pick].id]--
				diff[x.cands[k].id]++
			}
		}
		for id, v := range diff {
			if v < 0 && uses[id]+v <= 0 && !n.used[id] {
				return false
			}
		}
		for id, v := range diff {
			uses[id] += v
		}
		for _, x := range g {
			if k := to(x); k >= 0 && k != x.pick {
				x.pick, x.why = k, why
			}
		}
		return true
	}
	for i := range n.sites {
		x := &n.sites[i]
		if x.why != "untyped" || !x.method() {
			continue
		}
		most := x.pick
		for k, c := range x.cands {
			if uses[c.id] > uses[x.cands[most].id] {
				most = k
			}
		}
		if most != x.pick {
			uses[x.cands[x.pick].id]--
			uses[x.cands[most].id]++
			x.pick = most
		}
	}
	for _, k := range order {
		set(groups[k], func(x *site) int {
			if x.hasAlt {
				return x.alt
			}
			return -1
		}, "declared")
	}
	for id := range n.d.methods {
		id := uint32(id)
		if n.used[id] || uses[id] > 0 {
			continue
		}
		var at []gk
		for _, k := range order {
			for _, x := range groups[k] {
				if i := indexOf(x.cands, id); i >= 0 && x.method() {
					at = append(at, k)
					break
				}
			}
		}
		if len(at) != 1 {
			continue
		}
		t := n.w.find(n.d.methods[id].class)
		set(groups[at[0]], func(x *site) int {
			if i := indexOf(x.cands, id); i >= 0 && x.method() {
				return i
			}
			if t != nil {
				return n.under(x, t)
			}
			return -1
		}, "idle")
	}
}

func indexOf(c []cand, id uint32) int {
	return slices.IndexFunc(c, func(c cand) bool { return c.id == id })
}
