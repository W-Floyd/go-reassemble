package main

import (
	"encoding/binary"
	"fmt"
)

// A walker over .debug_info that keeps what debug/dwarf does not: where each attribute's bytes
// lie in the section, and in what form.

type attrSpec struct {
	attr, form uint64
	implicit   int64
}

type abbrev struct {
	tag      uint64
	children bool
	attrs    []attrSpec
}

func uleb(b []byte, p *int) uint64 {
	var v uint64
	for s := uint(0); ; s += 7 {
		c := b[*p]
		*p++
		v |= uint64(c&0x7f) << s
		if c&0x80 == 0 {
			return v
		}
	}
}

func sleb(b []byte, p *int) int64 {
	var v int64
	s := uint(0)
	for {
		c := b[*p]
		*p++
		v |= int64(c&0x7f) << s
		s += 7
		if c&0x80 == 0 {
			if s < 64 && c&0x40 != 0 {
				v |= -1 << s
			}
			return v
		}
	}
}

func parseAbbrevs(b []byte, off int) (map[uint64]*abbrev, error) {
	m := map[uint64]*abbrev{}
	p := off
	for p < len(b) {
		code := uleb(b, &p)
		if code == 0 {
			return m, nil
		}
		a := &abbrev{tag: uleb(b, &p), children: b[p] != 0}
		p++
		for {
			at, f := uleb(b, &p), uleb(b, &p)
			s := attrSpec{attr: at, form: f}
			if f == 0x21 {
				s.implicit = sleb(b, &p)
			}
			if at == 0 && f == 0 {
				break
			}
			a.attrs = append(a.attrs, s)
		}
		m[code] = a
	}
	return m, nil
}

// field is one attribute value of a DIE.
type field struct {
	pos, size int // bytes in the section; size 0 for none (flag_present, implicit_const)
	attr      uint64
	form      uint64
	die       int // offset of its DIE
	unit      int // offset of its unit's header
}

// walk lists every attribute of every DIE in a .debug_info section.
func walk(info, abbr []byte) ([]field, error) {
	var out []field
	cache := map[int]map[uint64]*abbrev{}
	for u := 0; u < len(info); {
		p := u
		length := int(binary.LittleEndian.Uint32(info[p:]))
		p += 4
		offSize := 4
		if length == 0xffffffff {
			length = int(binary.LittleEndian.Uint64(info[p:]))
			p += 8
			offSize = 8
		}
		end := p + length
		ver := int(binary.LittleEndian.Uint16(info[p:]))
		p += 2
		var abOff, addr int
		switch {
		case ver >= 5:
			unitType := info[p]
			addr = int(info[p+1])
			p += 2
			abOff = int(binary.LittleEndian.Uint32(info[p:]))
			p += offSize
			if unitType == 4 || unitType == 5 { // skeleton, split_compile: dwo id
				p += 8
			} else if unitType == 2 || unitType == 6 { // type, split_type
				p += 8 + offSize
			}
		case ver >= 2:
			abOff = int(binary.LittleEndian.Uint32(info[p:]))
			p += offSize
			addr = int(info[p])
			p++
		default:
			return nil, fmt.Errorf("dwarf version %d", ver)
		}
		ab, ok := cache[abOff]
		if !ok {
			var err error
			if ab, err = parseAbbrevs(abbr, abOff); err != nil {
				return nil, err
			}
			cache[abOff] = ab
		}
		for p < end {
			die := p
			code := uleb(info, &p)
			if code == 0 {
				continue
			}
			a := ab[code]
			if a == nil {
				return nil, fmt.Errorf("unit %#x: abbrev %d at %#x", u, code, die)
			}
			for _, s := range a.attrs {
				f := s.form
				if f == 0x16 { // indirect
					f = uleb(info, &p)
				}
				start := p
				var n int
				switch f {
				case 0x01:
					n = addr
				case 0x03:
					n = 2 + int(binary.LittleEndian.Uint16(info[p:]))
				case 0x04:
					n = 4 + int(binary.LittleEndian.Uint32(info[p:]))
				case 0x05, 0x12:
					n = 2
				case 0x06, 0x13, 0x1c:
					n = 4
				case 0x07, 0x14, 0x20, 0x24:
					n = 8
				case 0x08:
					for info[p+n] != 0 {
						n++
					}
					n++
				case 0x09, 0x18:
					q := p
					l := int(uleb(info, &q))
					n = q - p + l
				case 0x0a:
					n = 1 + int(info[p])
				case 0x0b, 0x0c, 0x11, 0x25, 0x29:
					n = 1
				case 0x0d:
					q := p
					sleb(info, &q)
					n = q - p
				case 0x0f, 0x15, 0x1a, 0x1b, 0x22, 0x23:
					q := p
					uleb(info, &q)
					n = q - p
				case 0x0e, 0x10, 0x17, 0x1d, 0x1f:
					n = offSize
				case 0x19, 0x21:
					n = 0
				case 0x1e:
					n = 16
				case 0x26, 0x2a:
					n = 2
				case 0x27, 0x2b:
					n = 3
				case 0x28, 0x2c:
					n = 4
				default:
					return nil, fmt.Errorf("unit %#x die %#x: form %#x", u, die, f)
				}
				out = append(out, field{start, n, s.attr, f, die, u})
				p += n
			}
		}
		u = end
	}
	return out, nil
}
