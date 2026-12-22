package main

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// dex is the parts of a DEX file the disassembler reads: its id pools and the code items
// its classes point at, in class_def order.
type dex struct {
	b       []byte
	strings []string // raw MUTF-8, as stored
	types   []uint32 // type_id -> string index
	protos  []proto
	fields  []member
	methods []member
	handles int
	classes []class
	codes   []code // code items, in class_def order, each once
	idx     *refs
	names   *naming

	defs        map[string]map[string]bool
	parents     map[string][]string
	definerMemo map[string]string
}

type class struct {
	typ, access, super, source uint32
	ifaces                     []uint32
	fields, methods            []classMember
}

type classMember struct {
	idx, access, code uint32
	static            bool // static field, or direct method
}

type proto struct {
	ret    uint32
	params []uint32
}

// member is a field_id or method_id: class type, name string, and type (field) or proto (method).
type member struct {
	class uint16
	typ   uint16
	name  uint32
}

type code struct {
	method uint32 // method_idx of the first method using it
	off    uint32 // code_item offset
	insns  []uint16
}

func (d *dex) u16(o uint32) uint16 { return binary.LittleEndian.Uint16(d.b[o:]) }
func (d *dex) u32(o uint32) uint32 { return binary.LittleEndian.Uint32(d.b[o:]) }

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

func parseDex(b []byte) (d *dex, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("dex: %v", r)
		}
	}()
	if len(b) < 0x70 || string(b[:4]) != "dex\n" {
		return nil, fmt.Errorf("not a dex file")
	}
	d = &dex{b: b}
	pool := func(at uint32) (n, off uint32) { return d.u32(at), d.u32(at + 4) }

	n, off := pool(0x38)
	d.strings = make([]string, n)
	for i := range d.strings {
		o := d.u32(off + 4*uint32(i))
		uleb(b, &o) // utf16 length
		e := o
		for b[e] != 0 {
			e++
		}
		d.strings[i] = string(b[o:e])
	}
	n, off = pool(0x40)
	d.types = make([]uint32, n)
	for i := range d.types {
		d.types[i] = d.u32(off + 4*uint32(i))
	}
	n, off = pool(0x48)
	d.protos = make([]proto, n)
	for i := range d.protos {
		o := off + 12*uint32(i)
		p := proto{ret: d.u32(o + 4)}
		if po := d.u32(o + 8); po != 0 {
			for j := range d.u32(po) {
				p.params = append(p.params, uint32(d.u16(po+4+2*j)))
			}
		}
		d.protos[i] = p
	}
	readMembers := func(at uint32) []member {
		n, off := pool(at)
		m := make([]member, n)
		for i := range m {
			o := off + 8*uint32(i)
			m[i] = member{class: d.u16(o), typ: d.u16(o + 2), name: d.u32(o + 4)}
		}
		return m
	}
	d.fields = readMembers(0x50)
	d.methods = readMembers(0x58)
	d.handles = d.mapCount(0x0008)

	n, off = pool(0x60)
	seen := map[uint32]bool{}
	for i := range n {
		o := off + 32*i
		c := class{typ: d.u32(o), access: d.u32(o + 4), super: d.u32(o + 8), source: d.u32(o + 16)}
		if io := d.u32(o + 12); io != 0 {
			for j := range d.u32(io) {
				c.ifaces = append(c.ifaces, uint32(d.u16(io+4+2*j)))
			}
		}
		if cd := d.u32(o + 24); cd != 0 {
			p := cd
			cnt := [4]uint32{uleb(b, &p), uleb(b, &p), uleb(b, &p), uleb(b, &p)}
			for k, n := range cnt {
				var idx uint32
				for range n {
					idx += uleb(b, &p)
					m := classMember{idx: idx, access: uleb(b, &p), static: k == 0 || k == 2}
					if k >= 2 {
						m.code = uleb(b, &p)
						if m.code != 0 && !seen[m.code] {
							seen[m.code] = true
							size := d.u32(m.code + 12)
							ins := make([]uint16, size)
							for q := range ins {
								ins[q] = d.u16(m.code + 16 + 2*uint32(q))
							}
							d.codes = append(d.codes, code{method: idx, off: m.code, insns: ins})
						}
						c.methods = append(c.methods, m)
					} else {
						c.fields = append(c.fields, m)
					}
				}
			}
		}
		d.classes = append(d.classes, c)
	}
	return d, nil
}

// mapCount is the size of the map_list entry of type t, or 0.
func (d *dex) mapCount(t uint16) int {
	m := d.u32(0x34)
	for i := range d.u32(m) {
		o := m + 4 + 12*i
		if d.u16(o) == t {
			return int(d.u32(o + 4))
		}
	}
	return 0
}

// naming rewrites names as text writes them: a defined class's descriptor, and a member
// by the class that defines it (a reference may name a subclass), its name and real signature.
type naming struct {
	types   map[string]string
	members map[string]string
}

func (d *dex) setNaming(n *naming) {
	d.names = n
	d.idx = nil
}

func (d *dex) realType(i uint32) string {
	if i == 0xffffffff || int(i) >= len(d.types) {
		return fmt.Sprintf("type@%d", i)
	}
	return d.strings[d.types[i]]
}

func (d *dex) mapType(desc string) string {
	if d.names == nil {
		return desc
	}
	n := 0
	for n < len(desc) && desc[n] == '[' {
		n++
	}
	if m, ok := d.names.types[desc[n:]]; ok {
		return desc[:n] + m
	}
	return desc
}

func (d *dex) typeName(i uint32) string { return d.mapType(d.realType(i)) }

func (d *dex) protoWith(i uint32, t func(uint32) string) string {
	if int(i) >= len(d.protos) {
		return fmt.Sprintf("proto@%d", i)
	}
	p := d.protos[i]
	var s strings.Builder
	s.WriteByte('(')
	for _, x := range p.params {
		s.WriteString(t(x))
	}
	s.WriteByte(')')
	s.WriteString(t(p.ret))
	return s.String()
}

func (d *dex) protoText(i uint32) string { return d.protoWith(i, d.typeName) }
func (d *dex) realProto(i uint32) string { return d.protoWith(i, d.realType) }

// memberKey is a field's or method's name and real signature.
func (d *dex) memberKey(m member, method bool) string {
	if method {
		return d.strings[m.name] + d.realProto(uint32(m.typ))
	}
	return d.strings[m.name] + ":" + d.realType(uint32(m.typ))
}

func (d *dex) memberName(m member, method bool) string {
	name := d.strings[m.name]
	if d.names == nil {
		return name
	}
	key := d.memberKey(m, method)
	if def := d.definer(d.realType(uint32(m.class)), key); def != "" {
		if r, ok := d.names.members[def+"->"+key]; ok {
			return r
		}
	}
	return name
}

// definer is the defined class, the given one or an ancestor, that declares key, or "".
func (d *dex) definer(class, key string) string {
	if d.defs == nil {
		d.defs = map[string]map[string]bool{}
		d.parents = map[string][]string{}
		d.definerMemo = map[string]string{}
		for _, c := range d.classes {
			desc := d.realType(c.typ)
			set := map[string]bool{}
			for _, f := range c.fields {
				set[d.memberKey(d.fields[f.idx], false)] = true
			}
			for _, m := range c.methods {
				set[d.memberKey(d.methods[m.idx], true)] = true
			}
			d.defs[desc] = set
			if c.super != 0xffffffff {
				d.parents[desc] = append(d.parents[desc], d.realType(c.super))
			}
			for _, t := range c.ifaces {
				d.parents[desc] = append(d.parents[desc], d.realType(t))
			}
		}
	}
	memo := class + "\x00" + key
	if r, ok := d.definerMemo[memo]; ok {
		return r
	}
	r := ""
	if set, ok := d.defs[class]; ok {
		if set[key] {
			r = class
		} else {
			for _, p := range d.parents[class] {
				if r = d.definer(p, key); r != "" {
					break
				}
			}
		}
	}
	d.definerMemo[memo] = r
	return r
}

func (d *dex) fieldText(i uint32) string {
	if int(i) >= len(d.fields) {
		return fmt.Sprintf("field@%d", i)
	}
	f := d.fields[i]
	return d.typeName(uint32(f.class)) + "->" + d.memberName(f, false) + ":" + d.typeName(uint32(f.typ))
}

func (d *dex) methodText(i uint32) string {
	if int(i) >= len(d.methods) {
		return fmt.Sprintf("method@%d", i)
	}
	m := d.methods[i]
	return d.typeName(uint32(m.class)) + "->" + d.memberName(m, true) + d.protoText(uint32(m.typ))
}

// residue is the file with every code item's instructions, the checksum and the signature
// zeroed: what assembling the text needs besides the text.
func (d *dex) residue() []byte {
	r := append([]byte(nil), d.b...)
	clear(r[8:32])
	for _, c := range d.codes {
		clear(r[c.off+16 : c.off+16+2*uint32(len(c.insns))])
	}
	return r
}
