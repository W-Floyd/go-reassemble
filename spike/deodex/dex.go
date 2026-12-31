package main

import (
	"encoding/binary"
	"fmt"
	"strings"
)

var le = binary.LittleEndian

type member struct{ class, name, typ string } // typ: a field's type, or a method's prototype

type classMember struct {
	id, access, code uint32
}

type classDef struct {
	name, super     string
	access          uint32
	ifaces          []string
	ifields         []classMember
	direct, virtual []classMember
	sfields         []classMember
}

type dexFile struct {
	b       []byte
	strs    []string
	types   []string
	protos  []string // "(params)ret"
	params  [][]string
	fields  []member
	methods []member
	mproto  []uint16
	classes []*classDef
}

func (d *dexFile) u16(o uint32) uint32 { return uint32(le.Uint16(d.b[o:])) }
func (d *dexFile) u32(o uint32) uint32 { return le.Uint32(d.b[o:]) }

func uleb(b []byte, o *uint32) uint32 {
	var v uint32
	for s := 0; ; s += 7 {
		c := b[*o]
		*o++
		v |= uint32(c&0x7f) << s
		if c < 0x80 {
			return v
		}
	}
}

func parseDex(b []byte) (d *dexFile, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("dex: %v", r)
		}
	}()
	if len(b) < 0x70 || string(b[:4]) != "dex\n" {
		return nil, fmt.Errorf("not a DEX file")
	}
	d = &dexFile{b: b}
	n, off := d.u32(0x38), d.u32(0x3c)
	for i := range n {
		o := d.u32(off + 4*i)
		uleb(b, &o)
		e := o
		for b[e] != 0 {
			e++
		}
		d.strs = append(d.strs, string(b[o:e]))
	}
	n, off = d.u32(0x40), d.u32(0x44)
	for i := range n {
		d.types = append(d.types, d.strs[d.u32(off+4*i)])
	}
	list := func(o uint32) (l []string) {
		if o != 0 {
			for i := range d.u32(o) {
				l = append(l, d.types[d.u16(o+4+2*i)])
			}
		}
		return l
	}
	n, off = d.u32(0x48), d.u32(0x4c)
	for i := range n {
		p := list(d.u32(off + 12*i + 8))
		d.params = append(d.params, p)
		d.protos = append(d.protos, "("+strings.Join(p, "")+")"+d.types[d.u32(off+12*i+4)])
	}
	n, off = d.u32(0x50), d.u32(0x54)
	for i := range n {
		o := off + 8*i
		d.fields = append(d.fields, member{d.types[d.u16(o)], d.strs[d.u32(o+4)], d.types[d.u16(o+2)]})
	}
	n, off = d.u32(0x58), d.u32(0x5c)
	for i := range n {
		o := off + 8*i
		d.methods = append(d.methods, member{d.types[d.u16(o)], d.strs[d.u32(o+4)], d.protos[d.u16(o+2)]})
		d.mproto = append(d.mproto, uint16(d.u16(o+2)))
	}
	n, off = d.u32(0x60), d.u32(0x64)
	for i := range n {
		o := off + 32*i
		c := &classDef{name: d.types[d.u32(o)], access: d.u32(o + 4), ifaces: list(d.u32(o + 12))}
		if s := d.u32(o + 8); s != 0xffffffff {
			c.super = d.types[s]
		}
		if p := d.u32(o + 24); p != 0 {
			cnt := [4]uint32{uleb(b, &p), uleb(b, &p), uleb(b, &p), uleb(b, &p)}
			for k, l := range []*[]classMember{&c.sfields, &c.ifields, &c.direct, &c.virtual} {
				var id uint32
				for range cnt[k] {
					id += uleb(b, &p)
					m := classMember{id: id, access: uleb(b, &p)}
					if k >= 2 {
						m.code = uleb(b, &p)
					}
					*l = append(*l, m)
				}
			}
		}
		d.classes = append(d.classes, c)
	}
	return d, nil
}

func (m member) key() string { return m.name + m.typ }

// local is a variable debug info names, and where it is one.
type local struct {
	from, to uint32
	reg      uint32
	typ      string
}

func (d *dexFile) locals(off, end uint32) (out []local) {
	if off == 0 {
		return nil
	}
	b := d.b
	uleb(b, &off)
	for range uleb(b, &off) {
		uleb(b, &off)
	}
	type l struct {
		at   uint32
		typ  string
		live bool
	}
	cur := map[uint32]*l{}
	stop := func(r, at uint32) {
		if c := cur[r]; c != nil && c.live {
			out = append(out, local{c.at, at, r, c.typ})
			c.live = false
		}
	}
	var at uint32
	for {
		op := b[off]
		off++
		switch op {
		case 0:
			for r := range cur {
				stop(r, end)
			}
			return out
		case 1:
			at += uleb(b, &off)
		case 2, 9: // sleb and uleb: as long
			uleb(b, &off)
		case 3, 4:
			r := uleb(b, &off)
			uleb(b, &off)
			t := uleb(b, &off)
			if op == 4 {
				uleb(b, &off)
			}
			stop(r, at)
			if t != 0 {
				cur[r] = &l{at, d.types[t-1], true}
			}
		case 5:
			stop(uleb(b, &off), at)
		case 6:
			if c := cur[uleb(b, &off)]; c != nil && !c.live {
				c.at, c.live = at, true
			}
		case 7, 8:
		default:
			at += uint32(op-10) / 15
		}
	}
}
