// Package squashfstest makes squashfs images for tests, as mksquashfs lays them out: files'
// blocks, blocks of the ends of many, and then the tables.
package squashfstest

import (
	"cmp"
	"context"
	"encoding/binary"
	"maps"
	"slices"
	"strings"

	squashfs "github.com/W-Floyd/go-squashfs"
)

// Mksquashfs is how it compresses unless told otherwise.
var Mksquashfs = squashfs.Encoder{Compressor: squashfs.Zlib, Release: 0x1310, Level: 9, WindowBits: 15}

// By compresses with e.
func By(e squashfs.Encoder) func([]byte) []byte {
	return func(b []byte) []byte {
		out, err := e.Compress(context.Background(), nil, b)
		if err != nil {
			panic(err)
		}
		return out
	}
}

type Image struct {
	Encoder     squashfs.Encoder    // of all blocks; the zero one is Mksquashfs
	Log         int                 // of the size of a block; 0 is 12
	Pack        func([]byte) []byte // of files' blocks; nil is as Encoder
	Options     []byte              // the compressor's, if it is not its defaults
	NoFragments bool                // files' ends are blocks of their own
	Extended    bool                // inodes are of the long kinds
	Unshared    bool                // files of the same bytes are stored each
	Plain       bool                // tables are stored, not compressed
	nodes       map[string]*node
}

type node struct {
	data []byte
	mode uint16
	link string // the path it is a hard link to
	kind uint16
	ref  uint64
	num  uint32
}

func (m *Image) add(p string, n *node) {
	if m.nodes == nil {
		m.nodes = map[string]*node{}
	}
	m.nodes[p] = n
}

func (m *Image) File(p string, data []byte) { m.add(p, &node{data: data, mode: 0o644, kind: 2}) }

// Link is another name of the file at to, which sorts before it.
func (m *Image) Link(p, to string) { m.add(p, &node{link: to}) }
func (m *Image) Symlink(p, target string) {
	m.add(p, &node{data: []byte(target), mode: 0o777, kind: 3})
}
func (m *Image) Dir(p string) { m.add(p, &node{kind: 1}) }

var le = binary.LittleEndian

// meta writes a table of metadata blocks.
type meta struct {
	pack     func([]byte) []byte
	out, cur []byte
	plain    bool
}

func (t *meta) pos() (uint32, uint16) { return uint32(len(t.out)), uint16(len(t.cur)) }

func (t *meta) write(b []byte) {
	t.cur = append(t.cur, b...)
	for len(t.cur) >= 8192 {
		t.flush(8192)
	}
}

func (t *meta) flush(n int) {
	if n == 0 {
		return
	}
	b, h := t.pack(t.cur[:n]), uint16(0)
	if t.plain || len(b) >= n {
		b, h = t.cur[:n], 1<<15
	}
	t.out = append(le.AppendUint16(t.out, uint16(len(b))|h), b...)
	t.cur = slices.Clone(t.cur[n:])
}

// place is where a file's content went.
type place struct {
	start         uint64
	lens          []uint32
	fragment, off uint32
}

func (m *Image) Bytes() []byte {
	log := cmp.Or(m.Log, 12)
	size := 1 << log
	e := m.Encoder
	if e.Level == 0 {
		e = Mksquashfs
	}
	pack := m.Pack
	if pack == nil {
		pack = By(e)
	}
	out := make([]byte, 96)
	flags := uint16(0x40)
	if m.Options != nil {
		flags |= 0x400
		out = append(le.AppendUint16(out, uint16(len(m.Options))|1<<15), m.Options...)
	}
	block := func(b []byte) uint32 {
		p, stored := pack(b), uint32(0)
		if len(p) >= len(b) {
			p, stored = b, 1<<24
		}
		out = append(out, p...)
		return uint32(len(p)) | stored
	}
	var ends []byte
	var fragments []byte
	endBlock := func() {
		if len(ends) > 0 {
			fragments = le.AppendUint64(fragments, uint64(len(out)))
			fragments = le.AppendUint64(fragments, uint64(block(ends)))
			ends = nil
		}
	}
	places := map[string]*place{}
	byPath := map[string]*place{}
	for _, p := range slices.Sorted(maps.Keys(m.nodes)) {
		n := m.nodes[p]
		if n.kind != 2 {
			continue
		}
		pl := places[string(n.data)]
		if pl == nil || m.Unshared {
			pl = &place{start: uint64(len(out)), fragment: 1<<32 - 1}
			b := n.data
			for len(b) >= size || len(b) > 0 && m.NoFragments {
				k := min(size, len(b))
				if strings.Trim(string(b[:k]), "\x00") == "" {
					pl.lens = append(pl.lens, 0)
				} else {
					pl.lens = append(pl.lens, block(b[:k]))
				}
				b = b[k:]
			}
			if len(b) > 0 {
				if len(ends)+len(b) > size {
					endBlock()
				}
				pl.fragment, pl.off = uint32(len(fragments)/16), uint32(len(ends))
				ends = append(ends, b...)
			}
			places[string(n.data)] = pl
		}
		byPath[p] = pl
	}
	endBlock()

	inodes, dirs := meta{plain: m.Plain, pack: By(e)}, meta{plain: m.Plain, pack: By(e)}
	num := uint32(0)
	ref := func(n *node) {
		num++
		b, off := inodes.pos()
		n.ref, n.num = uint64(b)<<16|uint64(off), num
	}
	head := func(n *node) []byte {
		kind := n.kind
		if m.Extended && kind != 3 {
			kind += 7
		}
		h := le.AppendUint16(nil, kind)
		h = le.AppendUint16(h, n.mode)
		h = append(h, make([]byte, 8)...)
		return le.AppendUint32(h, n.num)
	}
	var write func(dir string) *node
	write = func(dir string) *node {
		children := map[string]*node{}
		for _, p := range slices.Sorted(maps.Keys(m.nodes)) {
			rel, ok := strings.CutPrefix(p, dir)
			if !ok {
				continue
			}
			name, _, below := strings.Cut(rel, "/")
			n := m.nodes[p]
			switch {
			case children[name] != nil:
				continue
			case below || n.kind == 1:
				children[name] = write(dir + name + "/")
				continue
			case n.link != "":
				children[name] = m.nodes[n.link]
				continue
			}
			ref(n)
			h := head(n)
			pl := byPath[p]
			switch {
			case n.kind == 3:
				h = le.AppendUint32(h, 1)
				h = append(le.AppendUint32(h, uint32(len(n.data))), n.data...)
				inodes.write(h)
				children[name] = n
				continue
			case m.Extended:
				h = le.AppendUint64(h, pl.start)
				h = le.AppendUint64(h, uint64(len(n.data)))
				h = le.AppendUint64(h, 0)
				h = le.AppendUint32(h, 1)
				h = le.AppendUint32(h, pl.fragment)
				h = le.AppendUint32(h, pl.off)
				h = le.AppendUint32(h, 1<<32-1)
			default:
				h = le.AppendUint32(h, uint32(pl.start))
				h = le.AppendUint32(h, pl.fragment)
				h = le.AppendUint32(h, pl.off)
				h = le.AppendUint32(h, uint32(len(n.data)))
			}
			for _, l := range pl.lens {
				h = le.AppendUint32(h, l)
			}
			inodes.write(h)
			children[name] = n
		}
		at, off := dirs.pos()
		total := uint32(3)
		names := slices.Sorted(maps.Keys(children))
		for len(names) > 0 {
			first := children[names[0]]
			k := 0
			var es []byte
			for ; k < min(256, len(names)) && children[names[k]].ref>>16 == first.ref>>16; k++ {
				n := children[names[k]]
				es = le.AppendUint16(es, uint16(n.ref))
				es = le.AppendUint16(es, uint16(int32(n.num)-int32(first.num)))
				es = le.AppendUint16(es, n.kind)
				es = append(le.AppendUint16(es, uint16(len(names[k])-1)), names[k]...)
			}
			h := le.AppendUint32(nil, uint32(k-1))
			h = le.AppendUint32(h, uint32(first.ref>>16))
			h = append(le.AppendUint32(h, first.num), es...)
			dirs.write(h)
			total += uint32(len(h))
			names = names[k:]
		}
		n := &node{kind: 1, mode: 0o755}
		ref(n)
		h := head(n)
		if m.Extended {
			h = le.AppendUint32(h, 2)
			h = le.AppendUint32(h, total)
			h = le.AppendUint32(h, at)
			h = le.AppendUint32(h, 1)
			h = le.AppendUint16(h, 0)
			h = le.AppendUint16(h, off)
			h = le.AppendUint32(h, 1<<32-1)
		} else {
			h = le.AppendUint32(h, at)
			h = le.AppendUint32(h, 2)
			h = le.AppendUint16(h, uint16(total))
			h = le.AppendUint16(h, off)
			h = le.AppendUint32(h, 1)
		}
		inodes.write(h)
		return n
	}
	root := write("")

	table := func(t meta) uint64 {
		t.flush(len(t.cur))
		at := uint64(len(out))
		out = append(out, t.out...)
		return at
	}
	// indexed is a table found by an index of its blocks, which comes after them.
	indexed := func(b []byte) uint64 {
		var index []byte
		for part := range slices.Chunk(b, 8192) {
			t := meta{pack: By(e)}
			t.write(part)
			index = le.AppendUint64(index, table(t))
		}
		at := uint64(len(out))
		out = append(out, index...)
		return at
	}
	inodeAt := table(inodes)
	dirAt := table(dirs)
	fragmentAt := uint64(1<<64 - 1)
	if len(fragments) > 0 {
		fragmentAt = indexed(fragments)
	}
	idAt := indexed(make([]byte, 4))

	copy(out, "hsqs")
	le.PutUint32(out[4:], num)
	le.PutUint32(out[12:], uint32(size))
	le.PutUint32(out[16:], uint32(len(fragments)/16))
	for i, v := range []uint16{uint16(e.Compressor), uint16(log), flags, 1, 4, 0} {
		le.PutUint16(out[20+2*i:], v)
	}
	for i, v := range []uint64{root.ref, uint64(len(out)), idAt, 1<<64 - 1, inodeAt, dirAt, fragmentAt, 1<<64 - 1} {
		le.PutUint64(out[32+8*i:], v)
	}
	return append(out, make([]byte, (4096-len(out)%4096)%4096)...)
}
