package erofs

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
)

const (
	superAt  = 1024
	superLen = 128
	magic    = 0xe0f5e1e2

	// Incompatible features.
	zeroPadding  = 0x1 // a block's LZ4 is at the end of it
	bigCluster   = 0x2 // or that the compressors are configured
	chunked      = 0x4
	longPrefixes = 0x40 // of extended attributes, which are not looked at
	supported    = zeroPadding | bigCluster | chunked | longPrefixes

	slotLen      = 32
	direntLen    = 12
	kindRegular  = 0o100000
	kindDir      = 0o040000
	kindMask     = 0o170000
	noBlock      = 1<<32 - 1
	clusterCount = 1 << 11 // in a distance back: it is a count of blocks instead

	// Of a compressed file's map.
	compact2B  = 0x1
	big1, big2 = 0x2, 0x4

	plainCluster = 0
	headCluster  = 1
	nonHead      = 2

	// maxNames bounds the names of all directories, and maxDepth how deep they are.
	maxNames = 1 << 22
	maxDepth = 512
	// maxCluster is the most a compressed cluster takes, and maxPlain the most it may hold:
	// LZ4 expands at most 255 times.
	maxCluster = 1 << 20
	maxPlain   = 16 << 20
	// maxIndex bounds one file's cluster index.
	maxIndex = 256 << 20
)

type super struct {
	bits     uint // of a block's size
	block    int64
	size     int64 // of the image, by its blocks
	meta     int64
	root     uint64
	features uint32
}

func parseSuper(head []byte, size int64) (super, error) {
	le := binary.LittleEndian
	if len(head) < superAt+superLen || le.Uint32(head[superAt:]) != magic {
		return super{}, errors.New("no superblock")
	}
	b := head[superAt:]
	s := super{bits: uint(b[12]), root: uint64(le.Uint16(b[14:])), features: le.Uint32(b[80:])}
	if s.bits < 9 || s.bits > 16 {
		return s, fmt.Errorf("blocks of 1<<%d bytes", s.bits)
	}
	s.block = 1 << s.bits
	s.size = int64(le.Uint32(b[36:])) << s.bits
	s.meta = int64(le.Uint32(b[40:])) << s.bits
	switch {
	case s.features&^supported != 0:
		return s, fmt.Errorf("features %#x", s.features)
	case s.size == 0 || s.size > size || s.meta >= s.size:
		return s, fmt.Errorf("%d bytes of %d, inodes from %d", s.size, size, s.meta)
	case le.Uint16(b[86:]) != 0 || b[90] != 0:
		return s, errors.New("over several devices, or with large directory blocks")
	}
	return s, nil
}

// extent is n bytes of a file, from off on.
type extent struct {
	off, n int64
	at     int64 // in the image, negative for zeros
	// packed is the bytes it is compressed to, the zeros before them included; 0 if it is
	// stored as it is.
	packed int
}

type name struct{ path, mode string }

type file struct {
	names   []name // more than one if it is linked
	size    int64
	extents []extent
	input   uint32 // once it is known
}

type inode struct {
	mode   uint16
	size   int64
	layout int
	u      uint32
	end    int64 // of the inode and its attributes, in the image
	file   *file
	listed bool
}

type image struct {
	super
	obj     io.ReaderAt
	files   []*file
	empty   []reassemble.EmptyFile
	byInode map[uint64]*inode
	names   int
	total   int64
}

func (img *image) read(at, n int64) ([]byte, error) {
	if at < 0 || n < 0 || at > img.size-n {
		return nil, fmt.Errorf("%d bytes at %d, past the end", n, at)
	}
	b := make([]byte, n)
	if k, err := img.obj.ReadAt(b, at); int64(k) < n {
		return nil, cmp.Or(err, io.ErrUnexpectedEOF)
	}
	return b, nil
}

func read(ctx context.Context, obj io.ReaderAt, size int64) (*image, error) {
	head := make([]byte, min(size, superAt+superLen))
	if n, err := obj.ReadAt(head, 0); n < len(head) {
		return nil, cmp.Or(err, io.ErrUnexpectedEOF)
	}
	s, err := parseSuper(head, size)
	if err != nil {
		return nil, err
	}
	img := &image{super: s, obj: obj, byInode: map[uint64]*inode{}}
	root, err := img.inode(s.root)
	if err != nil {
		return nil, err
	}
	if root.mode&kindMask != kindDir {
		return nil, errors.New("the root is no directory")
	}
	return img, img.walk(ctx, root, "", 0)
}

func (img *image) inode(id uint64) (*inode, error) {
	if in := img.byInode[id]; in != nil {
		return in, nil
	}
	if id > uint64(img.size)/slotLen {
		return nil, fmt.Errorf("inode %d", id)
	}
	le := binary.LittleEndian
	at := img.meta + int64(id)*slotLen
	b, err := img.read(at, slotLen)
	if err != nil {
		return nil, err
	}
	format := le.Uint16(b)
	in := &inode{mode: le.Uint16(b[4:]), size: int64(le.Uint32(b[8:])), layout: int(format >> 1 & 7), u: le.Uint32(b[16:]), end: at + slotLen}
	if format&1 != 0 { // an extended one
		in.size, in.end = int64(le.Uint64(b[8:])), at+2*slotLen
	}
	if format>>5 != 0 || in.size < 0 || in.size > 1<<41 {
		return nil, fmt.Errorf("inode %d has the format %#x, and %d bytes", id, format, in.size)
	}
	if n := int64(le.Uint16(b[2:])); n > 0 {
		in.end += 12 + 4*(n-1)
	}
	img.byInode[id] = in
	return in, nil
}

// content is where in's bytes are.
func (img *image) content(in *inode) ([]extent, error) {
	blocks := (in.size + img.block - 1) >> img.bits
	switch in.layout {
	case 0:
		return img.stored(nil, 0, in.size, int64(in.u)<<img.bits)
	case 2: // its last block's bytes follow the inode
		tail := in.size % img.block
		if tail == 0 {
			return img.stored(nil, 0, in.size, int64(in.u)<<img.bits)
		}
		es, err := img.stored(nil, 0, in.size-tail, int64(in.u)<<img.bits)
		if err != nil {
			return nil, err
		}
		if in.end>>img.bits != (in.end+tail-1)>>img.bits {
			return nil, fmt.Errorf("%d bytes at %d, over a block's end", tail, in.end)
		}
		return img.stored(es, in.size-tail, tail, in.end)
	case 1, 3:
		return img.clusters(in)
	case 4:
		format := in.u & 0xffff
		if format&^0x3f != 0 || img.bits+uint(format&0x1f) > 40 {
			return nil, fmt.Errorf("chunks of the format %#x", format)
		}
		bits, each := img.bits+uint(format&0x1f), int64(4)
		if format&0x20 != 0 {
			each = 8
		}
		n := (in.size + 1<<bits - 1) >> bits
		if n > blocks || n > maxIndex/each {
			return nil, fmt.Errorf("%d chunks", n)
		}
		b, err := img.read((in.end+each-1)&^(each-1), n*each)
		if err != nil {
			return nil, err
		}
		var es []extent
		for i := range n {
			e := b[i*each:][:each]
			if each == 8 && binary.LittleEndian.Uint32(e) != 0 {
				return nil, errors.New("a chunk on another device")
			}
			at := int64(binary.LittleEndian.Uint32(e[each-4:]))
			off := i << bits
			k := min(int64(1)<<bits, in.size-off)
			if at == noBlock {
				es = append(es, extent{off: off, n: k, at: -1})
			} else if es, err = img.stored(es, off, k, at<<img.bits); err != nil {
				return nil, err
			}
		}
		return es, nil
	}
	return nil, fmt.Errorf("the layout %d", in.layout)
}

func (img *image) stored(es []extent, off, n, at int64) ([]extent, error) {
	if n == 0 {
		return es, nil
	}
	if at < superAt+superLen || at > img.size-n {
		return nil, fmt.Errorf("%d bytes at %d", n, at)
	}
	if k := len(es) - 1; k >= 0 && es[k].at >= 0 && es[k].at+es[k].n == at {
		es[k].n += n
		return es, nil
	}
	return append(es, extent{off: off, n: n, at: at}), nil
}

// cluster is an entry of a compressed file's index: of a head, or a plain one, the first
// block of what starts at of in it; of any other, how many blocks that takes, if it says.
type cluster struct {
	kind  int
	of    int64
	block int64
	count int64
}

// clusters is the extents of a compressed file.
func (img *image) clusters(in *inode) ([]extent, error) {
	at := (in.end + 7) &^ 7
	h, err := img.read(at, 8)
	if err != nil {
		return nil, err
	}
	advise := binary.LittleEndian.Uint16(h[4:])
	bits := img.bits + uint(h[7]&0xf)
	switch {
	case h[7]&0xf0 != 0 || advise&^(compact2B|big1|big2) != 0 || h[0]|h[1]|h[2]|h[3] != 0:
		return nil, fmt.Errorf("a map % x", h)
	case h[6] != 0:
		return nil, fmt.Errorf("compressors %#x", h[6])
	case bits > 14:
		return nil, fmt.Errorf("clusters of 1<<%d bytes", bits)
	}
	n := (in.size + 1<<bits - 1) >> bits
	if n > maxIndex/8 {
		return nil, fmt.Errorf("%d clusters", n)
	}
	var cs []cluster
	if in.layout == 1 {
		cs, err = img.fullIndex(at+16, n)
	} else {
		cs, err = img.compactIndex(at+8, n, bits, advise)
	}
	if err != nil {
		return nil, err
	}
	var es []extent
	for i, c := range cs {
		if c.kind == nonHead {
			if i == 0 {
				return nil, errors.New("its first cluster is no head")
			}
			continue
		}
		off := int64(i)<<bits + c.of
		if off == in.size && i > 0 && i == len(cs)-1 && c.kind == plainCluster {
			break // it only says where the last one ends
		}
		if c.of >= 1<<bits || off >= in.size || i == 0 && off != 0 {
			return nil, fmt.Errorf("cluster %d starts at %d", i, c.of)
		}
		e := extent{off: off, n: in.size - off, at: c.block << img.bits, packed: int(img.block)}
		if i+1 < len(cs) && cs[i+1].count > 0 {
			e.packed = int(cs[i+1].count << img.bits)
		}
		if k := len(es) - 1; k >= 0 {
			es[k].n = off - es[k].off
		}
		if e.packed > maxCluster || e.at < superAt+superLen || e.at > img.size-int64(e.packed) {
			return nil, fmt.Errorf("a cluster of %d bytes at %d", e.packed, e.at)
		}
		if c.kind == plainCluster {
			e.packed = -e.packed
		}
		es = append(es, e)
	}
	for i := range es {
		switch e := &es[i]; {
		case e.packed < 0:
			if e.n > int64(-e.packed) {
				return nil, fmt.Errorf("%d bytes stored in %d", e.n, -e.packed)
			}
			e.packed = 0
		case e.n > maxPlain:
			return nil, fmt.Errorf("%d bytes in one cluster", e.n)
		}
	}
	return es, nil
}

func (img *image) fullIndex(at, n int64) ([]cluster, error) {
	b, err := img.read(at, 8*n)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	cs := make([]cluster, n)
	for i := range cs {
		e := b[8*i:][:8]
		c := cluster{kind: int(le.Uint16(e) & 3)}
		switch {
		case le.Uint16(e)&^3 != 0 || c.kind > nonHead:
			return nil, fmt.Errorf("cluster %d says %#x", i, le.Uint16(e))
		case c.kind != nonHead:
			c.of, c.block = int64(le.Uint16(e[2:])), int64(le.Uint32(e[4:]))
		case le.Uint16(e[4:])&clusterCount != 0:
			c.count = int64(le.Uint16(e[4:]) &^ clusterCount)
		}
		cs[i] = c
	}
	return cs, nil
}

// compactIndex reads the index in its packs: of 2 clusters in 8 bytes up to where packs of 16
// in 32 bytes may start, then those, then again of 2. A pack ends with the block before its
// first head's, or with that where large clusters may be; where the others' are is by what is
// before them in it.
func (img *image) compactIndex(at, n int64, bits uint, advise uint16) ([]cluster, error) {
	first := min((32-at%32)/4&7, n)
	wide := int64(0)
	if advise&compact2B != 0 {
		if bits > 12 {
			return nil, errors.New("a pack of large clusters")
		}
		wide = (n - first) / 16 * 16
	}
	low := max(bits, 12)
	left := n
	var cs []cluster
	pack := func(count, size int64) error {
		b, err := img.read(at, size)
		if err != nil {
			return err
		}
		at += size
		le := binary.LittleEndian
		each := uint((size - 4) * 8 / count)
		base := int64(le.Uint32(b[size-4:]))
		wide := append(b[:size-4:size-4], 0, 0, 0, 0)
		p := make([]cluster, 0, count)
		lows := make([]int64, 0, count)
		for i := range uint(count) {
			v := le.Uint32(wide[i*each/8:]) >> (i * each % 8)
			lo, kind := int64(v&(1<<low-1)), int(v>>low&3)
			c := cluster{kind: kind}
			switch {
			case kind > nonHead:
				return fmt.Errorf("cluster %d of the kind %d", int64(len(cs))+int64(i), kind)
			case kind != nonHead:
				c.of = lo
			case lo&clusterCount != 0:
				if advise&(big1|big2) == 0 {
					return errors.New("a large cluster, unsaid")
				}
				c.count = lo &^ clusterCount
			}
			p, lows = append(p, c), append(lows, lo)
		}
		if advise&(big1|big2) == 0 {
			block := base
			for i := range p {
				if p[i].kind != nonHead {
					block++
					p[i].block = block
				}
			}
		} else { // the base is the first head's own
			block := base
			for i := range p {
				switch {
				case p[i].kind != nonHead:
					p[i].block = block
					block++
				case p[i].count > 0:
					block += p[i].count - 1
					if i == 0 { // its head is in the pack before
						block++
					}
				}
			}
		}
		cs = append(cs, p[:min(count, left)]...)
		left -= min(count, left)
		return nil
	}
	for _, r := range []struct{ n, count, size int64 }{{first, 2, 8}, {wide, 16, 32}, {n - first - wide, 2, 8}} {
		for k := int64(0); k < r.n; k += r.count {
			if err := pack(r.count, r.size); err != nil {
				return nil, err
			}
		}
	}
	return cs, nil
}

// file is in's, once for all its names.
func (img *image) file(in *inode) (*file, error) {
	if in.file != nil {
		return in.file, nil
	}
	// A few bytes may declare many.
	if img.total += in.size; img.total > 1<<30 && img.total/256 > img.size {
		return nil, fmt.Errorf("%d bytes hold %d", img.size, img.total)
	}
	es, err := img.content(in)
	if err != nil {
		return nil, err
	}
	in.file = &file{size: in.size, extents: es}
	img.files = append(img.files, in.file)
	return in.file, nil
}

// walk lists what is in directory in, whose path is at.
func (img *image) walk(ctx context.Context, in *inode, at string, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if in.listed || depth > maxDepth {
		return fmt.Errorf("%s: a directory listed twice, or %d deep", at, depth)
	}
	in.listed = true
	es, err := img.content(in)
	if err != nil {
		return fmt.Errorf("%s: %w", at, err)
	}
	le := binary.LittleEndian
	for _, e := range es {
		if e.packed != 0 || e.at < 0 {
			return fmt.Errorf("%s: a directory compressed", at)
		}
		for off := int64(0); off < e.n; off += img.block {
			b, err := img.read(e.at+off, min(img.block, e.n-off))
			if err != nil {
				return err
			}
			if len(b) < direntLen {
				return fmt.Errorf("%s: %d bytes of a directory", at, len(b))
			}
			n := int(le.Uint16(b[8:]))
			if n%direntLen != 0 || n == 0 || n > len(b) {
				return fmt.Errorf("%s: names from %d on", at, n)
			}
			n /= direntLen
			for i := range n {
				from, to := int(le.Uint16(b[i*direntLen+8:])), len(b)
				if i+1 < n {
					to = int(le.Uint16(b[(i+1)*direntLen+8:]))
				}
				if from >= to || to > len(b) || from < n*direntLen {
					return fmt.Errorf("%s: a name from %d to %d", at, from, to)
				}
				s, _, _ := strings.Cut(string(b[from:to]), "\x00")
				if s == "." || s == ".." {
					continue
				}
				if s == "" || strings.Contains(s, "/") {
					return fmt.Errorf("%s: a file named %q", at, s)
				}
				if img.names++; img.names > maxNames {
					return errors.New("too many names")
				}
				if err := img.entry(ctx, le.Uint64(b[i*direntLen:]), path.Join(at, s), depth); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (img *image) entry(ctx context.Context, id uint64, p string, depth int) error {
	in, err := img.inode(id)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	mode := strconv.FormatInt(int64(in.mode&0o7777), 8)
	switch in.mode & kindMask {
	case kindDir:
		return img.walk(ctx, in, p, depth+1)
	case kindRegular:
		if in.size == 0 {
			img.empty = append(img.empty, reassemble.EmptyFile{Path: p, Mode: mode})
			return nil
		}
		f, err := img.file(in)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		f.names = append(f.names, name{p, mode})
	}
	return nil
}

// find is the index of the extent of f that holds its byte off.
func (f *file) find(off int64) int {
	i, found := slices.BinarySearchFunc(f.extents, off, func(e extent, off int64) int { return cmp.Compare(e.off, off) })
	if !found {
		i--
	}
	return i
}
