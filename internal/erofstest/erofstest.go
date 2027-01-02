// Package erofstest makes EROFS images for tests, as mkfs.erofs lays them out: LZ4 at the end of
// its clusters, and short ends of files that are not compressed after their inodes.
package erofstest

import (
	"context"
	"encoding/binary"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/W-Floyd/go-lz4/lz4"
)

const Block = 4096

// LZ4 fills clusters as a release of the library does; level 0 is its fast compressor.
func LZ4(r lz4.Release, level int) func(plain []byte, size int) ([]byte, int) {
	v := lz4.Version{Release: r}
	return func(plain []byte, size int) (b []byte, n int) {
		if level == 0 {
			b, n, _ = v.CompressDestSize(context.Background(), nil, plain, size)
		} else {
			b, n, _ = v.CompressHCDestSize(context.Background(), nil, plain, size, level)
		}
		return b, n
	}
}

type Image struct {
	// Pack compresses what it can of plain's start to size bytes, and says how much; nil is
	// as mkfs.erofs -zlz4hc does.
	Pack func(plain []byte, size int) ([]byte, int)
	// How files are laid out, compressed with a compact index unless one of these.
	Stored bool
	Chunk  int // blocks in each of the chunks they are stored in, equal ones once
	Full   bool

	Clusters int  // blocks a cluster may take; 0 is 1
	Wide     bool // no packs of 16 in the compact index
	Slots    bool // chunks are listed with their devices
	Extended bool // inodes are of the long kind
	NoInline bool
	Attrs    int // bytes of extended attributes after each inode, 12 and 4 at a time

	// At is where each path's inode is, once Bytes has been called.
	At    map[string]int
	nodes map[string]*node
}

type node struct {
	data   []byte
	mode   uint16
	link   string // the path it is a hard link to
	kids   []string
	layout int
	u      uint32
	index  []byte // after the inode, 8-aligned
	tail   []byte // after the inode
	nid    int
}

func (m *Image) add(p string, n *node) {
	if m.nodes == nil {
		m.nodes = map[string]*node{"": {mode: 0o040755}}
	}
	m.nodes[p] = n
	for p != "" {
		dir, base := path.Split(p)
		dir = strings.TrimSuffix(dir, "/")
		if m.nodes[dir] == nil {
			m.nodes[dir] = &node{mode: 0o040755}
		}
		if d := m.nodes[dir]; !slices.Contains(d.kids, base) {
			d.kids = append(d.kids, base)
		}
		p = dir
	}
}

func (m *Image) File(p string, data []byte) { m.add(p, &node{data: data, mode: 0o100644}) }
func (m *Image) Dir(p string)               { m.add(p, &node{mode: 0o040755}) }
func (m *Image) Symlink(p, target string)   { m.add(p, &node{data: []byte(target), mode: 0o120777}) }
func (m *Image) Link(p, to string)          { m.add(p, &node{link: to}) }
func pad(b []byte, to int) []byte           { return append(b, make([]byte, (to-len(b)%to)%to)...) }

var le = binary.LittleEndian

// flat lays n's data out as it is, its end after the inode unless NoInline.
func (m *Image) flat(out []byte, n *node) []byte {
	n.u = uint32(len(out) / Block)
	whole := len(n.data)
	if !m.NoInline {
		whole = whole / Block * Block
		n.tail, n.layout = n.data[whole:], 2
	}
	return pad(append(out, n.data[:whole]...), Block)
}

func (m *Image) chunks(out []byte, n *node, seen map[string]uint32) []byte {
	size := m.Chunk * Block
	for size>>n.u > Block {
		n.u++
	}
	n.layout = 4
	if m.Slots {
		n.u |= 0x20
	}
	for c := range slices.Chunk(n.data, size) {
		at, ok := seen[string(c)]
		if !ok {
			at = uint32(len(out) / Block)
			if len(strings.Trim(string(c), "\x00")) == 0 {
				at = 1<<32 - 1
			} else {
				out = pad(append(out, c...), Block)
			}
			seen[string(c)] = at
		}
		if m.Slots {
			n.index = le.AppendUint32(n.index, 0)
		}
		n.index = le.AppendUint32(n.index, at)
	}
	return out
}

// entry is of a cluster index: a head of where in the cluster and which block, or a distance
// back and on.
type entry struct{ kind, of, block, back, on int }

func (m *Image) compress(out []byte, n *node) ([]byte, []entry) {
	pack, clusters := m.Pack, max(m.Clusters, 1)
	if pack == nil {
		pack = LZ4(lz4.V1_9_4, 9)
	}
	es := make([]entry, (len(n.data)+Block-1)/Block)
	for i := range es {
		es[i].kind = -1
	}
	for pos := 0; pos < len(n.data); {
		at := len(out) / Block
		packed, took := pack(n.data[pos:], clusters*Block)
		room := (len(packed) + Block - 1) / Block * Block
		h := &es[pos/Block]
		*h = entry{kind: 1, of: pos % Block, block: at}
		if took <= room {
			h.kind, took = 0, min(Block, len(n.data)-pos)
			out = pad(append(out, n.data[pos:pos+took]...), Block)
		} else {
			out = append(append(out, make([]byte, room-len(packed))...), packed...)
			if clusters > 1 {
				es[pos/Block+1] = entry{kind: 2, back: 1<<11 | room/Block}
			}
		}
		pos += took
	}
	if e := &es[len(es)-1]; e.kind == -1 && len(n.data)%Block != 0 {
		*e = entry{of: len(n.data) % Block, block: len(out) / Block}
	}
	head, next := 0, len(es)
	for i := range es {
		if es[i].kind == -1 || es[i].kind == 2 {
			if es[i].kind = 2; es[i].back == 0 {
				es[i].back = i - head
			}
		} else {
			head = i
		}
	}
	for i := len(es) - 1; i >= 0; i-- {
		if es[i].kind == 2 {
			es[i].on = next - i
		} else {
			next = i
		}
	}
	return out, es
}

// indexed encodes es for an inode ending at end.
func (m *Image) indexed(es []entry, end int) []byte {
	advise, wide := 0, !m.Full && !m.Wide
	if wide {
		advise |= 1
	}
	if m.Clusters > 1 {
		advise |= 2
	}
	b := []byte{0, 0, 0, 0, byte(advise), 0, 0, 0}
	if m.Full {
		b = append(b, make([]byte, 8)...)
		for _, e := range es {
			b = le.AppendUint16(b, uint16(e.kind))
			b = le.AppendUint16(b, uint16(e.of))
			if e.kind == 2 {
				b = le.AppendUint16(b, uint16(e.back))
				b = le.AppendUint16(b, uint16(e.on))
			} else {
				b = le.AppendUint32(b, uint32(e.block))
			}
		}
		return b
	}
	start := (end+7)&^7 + 8
	for len(es) > 0 {
		count, bits := 2, 16
		if wide && (start+len(b)-8)%32 == 0 && len(es) >= 16 {
			count, bits = 16, 14
		}
		p := make([]byte, bits*count/8+4)
		base := -1
		for i := range count {
			e := entry{kind: 2} // past the end
			if i < len(es) {
				e = es[i]
			}
			v := e.of
			if e.kind == 2 {
				if v = e.back; i == count-1 && v&(1<<11) == 0 {
					v = min(e.on, 1<<11-1)
				}
			} else if base < 0 {
				base = e.block
			}
			v |= e.kind << 12
			for k := range 14 {
				p[(i*bits+k)/8] |= byte(v>>k&1) << ((i*bits + k) % 8)
			}
		}
		switch {
		case base < 0:
			base = 0
		case m.Clusters <= 1:
			base--
		case es[0].back&(1<<11) != 0: // of a head in the pack before
			base -= es[0].back &^ (1 << 11)
		}
		le.PutUint32(p[len(p)-4:], uint32(base))
		b = append(b, p...)
		es = es[min(count, len(es)):]
	}
	return b
}

func (m *Image) Bytes() []byte {
	out := make([]byte, Block)
	paths := slices.Sorted(maps.Keys(m.nodes))
	features := uint32(1)
	indexes := map[*node][]entry{}
	seen := map[string]uint32{}
	for _, p := range paths {
		switch n := m.nodes[p]; {
		case n.mode == 0o040755:
			// Its names' places are known now, and its inodes' numbers later.
			slices.Sort(n.kids)
			n.data = m.list(p)
			out = m.flat(out, n)
		case n.mode == 0o120777, m.Stored && n.link == "", len(n.data) == 0:
			if n.link == "" {
				out = m.flat(out, n)
			}
		case m.Chunk > 0:
			features |= 4
			out = m.chunks(out, n, seen)
		default:
			if n.layout = 3; m.Full {
				n.layout = 1
			}
			out, indexes[n] = m.compress(out, n)
		}
	}
	if m.Clusters > 1 {
		features |= 2
	}
	// The inodes, 32 bytes a slot.
	meta := len(out)
	var ino []byte
	m.At = map[string]int{}
	for _, p := range paths {
		n := m.nodes[p]
		if n.link != "" {
			continue
		}
		size, count := 32, 0
		if m.Extended {
			size = 64
		}
		if m.Attrs > 0 {
			count = 1 + (m.Attrs-12)/4
		}
		end := size + m.Attrs
		ino = pad(ino, 32)
		if len(n.tail) > 0 { // which is in one block
			for from := len(ino) + end; from/Block != (from+len(n.tail)-1)/Block; from += 32 {
				ino = append(ino, make([]byte, 32)...)
			}
		}
		at := len(ino)
		m.At[p], n.nid = meta+at, at/32
		b := make([]byte, end)
		le.PutUint16(b, uint16(n.layout<<1))
		le.PutUint16(b[2:], uint16(count))
		le.PutUint16(b[4:], n.mode)
		le.PutUint16(b[6:], 1)
		le.PutUint32(b[8:], uint32(len(n.data)))
		le.PutUint32(b[16:], n.u)
		if m.Extended {
			b[0] |= 1
		}
		ino = append(append(ino, b...), n.tail...)
		if es := indexes[n]; es != nil {
			n.index = m.indexed(es, len(ino))
		}
		if n.index != nil {
			ino = append(pad(ino, 8), n.index...)
		}
	}
	out = pad(append(out, ino...), Block)
	for _, p := range paths { // again, now with the numbers
		if n := m.nodes[p]; n.mode == 0o040755 {
			b := m.list(p)
			k := copy(out[int(n.u)*Block:][:len(b)-len(n.tail)], b)
			if len(n.tail) > 0 {
				size := 32 + m.Attrs
				if m.Extended {
					size += 32
				}
				copy(out[m.At[p]+size:], b[k:])
			}
		}
	}
	s := out[1024:]
	le.PutUint32(s, 0xe0f5e1e2)
	s[12] = 12
	le.PutUint16(s[14:], uint16(m.nodes[""].nid))
	le.PutUint32(s[36:], uint32(len(out)/Block))
	le.PutUint32(s[40:], uint32(meta/Block))
	le.PutUint32(s[80:], features)
	return out
}

// list is the directory at p.
func (m *Image) list(p string) []byte {
	of := func(p string) *node {
		n := m.nodes[p]
		if n.link != "" {
			n = m.nodes[n.link]
		}
		return n
	}
	names := append([]string{".", ".."}, m.nodes[p].kids...)
	slices.Sort(names)
	var out []byte
	for len(names) > 0 {
		n, room := 0, Block
		for n < len(names) && room >= 12+len(names[n]) {
			room -= 12 + len(names[n])
			n++
		}
		var ents, text []byte
		for _, s := range names[:n] {
			at := path.Join(p, s)
			switch {
			case s == ".":
				at = p
			case s == "..":
				if at = path.Dir(p); at == "." {
					at = ""
				}
			}
			ents = le.AppendUint64(ents, uint64(of(at).nid))
			ents = le.AppendUint16(ents, uint16(12*n+len(text)))
			ents = append(ents, 0, 0)
			text = append(text, s...)
		}
		out = append(append(out, ents...), text...)
		if names = names[n:]; len(names) > 0 {
			out = pad(out, Block)
		}
	}
	return out
}
