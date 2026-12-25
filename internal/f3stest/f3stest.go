// Package f3stest makes QNX FFS3 (f3s) images for tests, laid out as those seen: extents fill
// units in turn, their data from the start and their headers from the end, and a spare is last.
package f3stest

import (
	"cmp"
	"encoding/binary"
	"maps"
	"path"
	"slices"
	"strings"
)

const (
	None    = 1<<32 - 1
	unitLen = 0x10
)

type Image struct {
	Log   int    // of the size of a unit; 0 is 12
	Mount string // "" is "/"
	Pad   byte   // after names
	Order []int  // where each logical unit goes; nil is in order. The spare is last.
	nodes map[string]node
}

type node struct {
	mode uint16
	data []byte
}

func (m *Image) add(p string, n node) {
	if m.nodes == nil {
		m.nodes = map[string]node{"": {mode: 0o040755}}
	}
	for d := path.Dir(p); d != "."; d = path.Dir(d) {
		if _, ok := m.nodes[d]; ok {
			break
		}
		m.nodes[d] = node{mode: 0o040755}
	}
	m.nodes[p] = n
}

func (m *Image) File(p string, data []byte) { m.add(p, node{0o100644, data}) }
func (m *Image) Symlink(p, target string)   { m.add(p, node{0o120777, []byte(target)}) }
func (m *Image) Dir(p string)               { m.add(p, node{mode: 0o040755}) }

var be = binary.BigEndian

type extent struct {
	unit, index int
	off         int
	kind        uint32
	data        []byte
	next        uint32
}

func (e *extent) pointer() uint32 { return uint32(e.unit+1)<<16 | uint32(e.index) }

type builder struct {
	m     *Image
	size  int
	units [][]*extent
	top   int                 // of the data in the last unit
	in    map[string][]string // the paths in each directory, sorted
}

// room is what an extent put in the last unit may hold.
func (b *builder) room() int {
	return b.size - b.top - 32*(len(b.units[len(b.units)-1])+1)
}

func (b *builder) grow() {
	b.units = append(b.units, nil)
	b.top = 0
	b.put(1, make([]byte, unitLen))
	b.put(1, make([]byte, 0x18))
}

func (b *builder) put(kind uint32, data []byte) *extent {
	if b.room() < len(data) {
		b.grow()
	}
	u := len(b.units) - 1
	e := &extent{unit: u, index: len(b.units[u]), off: b.top, kind: kind, data: data, next: None}
	b.units[u] = append(b.units[u], e)
	b.top += (len(data) + 3) &^ 3
	return e
}

// link chains es, and returns the pointer to the first.
func link(es []*extent) uint32 {
	for i := range len(es) - 1 {
		es[i].next = es[i+1].pointer()
	}
	return es[0].pointer()
}

func (b *builder) entry(name string, mode uint16) *extent {
	d := be.AppendUint16(nil, 8)
	d = be.AppendUint16(d, uint16(len(name)+1))
	d = append(be.AppendUint32(d, None), name...)
	for d = append(d, 0); len(d)%4 != 0; {
		d = append(d, b.m.Pad)
	}
	d = be.AppendUint16(be.AppendUint16(d, 0x14), mode)
	return b.put(2, append(d, make([]byte, 16)...))
}

// content puts what the node at p holds, and points its entry e there.
func (b *builder) content(p string, e *extent) {
	n := b.m.nodes[p]
	var es []*extent
	if n.mode>>12 == 4 {
		in := b.in[p]
		for _, q := range in {
			es = append(es, b.entry(path.Base(q), b.m.nodes[q].mode))
		}
		for i, q := range in {
			b.content(q, es[i])
		}
		if len(in) == 0 {
			es = append(es, b.put(2, nil))
		}
	} else {
		// Pieces fill their unit, down to the header of the last.
		for left := n.data; len(left) > 0 || len(es) == 0; {
			if b.room() < min(4, len(left)) {
				b.grow()
			}
			k := min(len(left), b.room(), 0xfffc)
			es = append(es, b.put(3, left[:k]))
			left = left[k:]
		}
	}
	be.PutUint32(e.data[4:], link(es))
}

func (m *Image) Bytes() []byte {
	b := &builder{m: m, size: 1 << cmp.Or(m.Log, 12), in: map[string][]string{}}
	for _, p := range slices.Sorted(maps.Keys(m.nodes)) {
		if p != "" {
			dir, _ := path.Split(p)
			dir = strings.TrimSuffix(dir, "/")
			b.in[dir] = append(b.in[dir], p)
		}
	}
	b.grow()
	boot := b.put(1, []byte("\x00\x18\x03\x00QSSL_F3S\x00\x00\x00\x00\x00\x01\x00\x02\x00\x00\x00\x00"))
	root := b.entry(cmp.Or(m.Mount, "/"), 0o040755)
	be.PutUint32(boot.data[20:], root.pointer())
	b.content("", root)

	units := len(b.units)
	be.PutUint16(boot.data[14:], uint16(units+1))
	out := make([]byte, (units+1)*b.size)
	for i := range out {
		out[i] = 0xff
	}
	b.units = append(b.units, []*extent{{kind: 1, data: make([]byte, unitLen), next: None}})
	for i, es := range b.units {
		at := i
		if i < units && m.Order != nil {
			at = m.Order[i]
		}
		u := out[at*b.size:][:b.size]
		h := es[0].data
		copy(h, "\x00\x10B\xff\x00\x00\xff\xff")
		be.PutUint16(h[4:], uint16(cmp.Or(m.Log, 12)))
		be.PutUint32(h[12:], boot.pointer())
		if i < units {
			be.PutUint16(es[1].data, 0x18)
			be.PutUint16(es[1].data[2:], uint16(i+1))
			es[1].data[0x17] = byte(i)
		}
		for k, e := range es {
			copy(u[e.off:], e.data)
			status := 0xfc3c | e.kind<<8
			if k == len(es)-1 {
				status |= 0x80
			}
			if e.next == None {
				status |= 2
			}
			h := u[b.size-32*(k+1):]
			for s := range 3 {
				be.PutUint32(h[4*s:], status)
			}
			h[0x13] = 0
			be.PutUint16(h[0x14:], uint16(e.off/4))
			be.PutUint16(h[0x16:], uint16(len(e.data)))
			be.PutUint32(h[0x18:], e.next)
		}
	}
	return out
}
