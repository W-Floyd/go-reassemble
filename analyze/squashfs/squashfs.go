// Package squashfs decomposes squashfs images (version 4.0, zlib) into their regular files, as
// a zlibblocks@1 of the files' blocks, those of many files' ends included, and the rest of the
// image: its superblock and tables, and every block zlib does not compress to the same bytes,
// go into one metadata child.
package squashfs

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/verity"
	"github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/ops/zlibblocks"
)

var ID = reassemble.OpID{Name: "squashfs", Version: 2} // 2 takes verity data off

// KindMetadata marks the child holding what of an image is no file's, as ext4's does.
const KindMetadata = "squashfs-metadata"

const (
	superLen    = 96
	zlibbed     = 1     // a compressor
	hasOptions  = 0x400 // a superblock flag
	metaLen     = 8 << 10
	metaStored  = 1 << 15 // in a metadata block's length
	blockStored = 1 << 24 // in a data block's length
	none        = 1<<32 - 1
	fragmentLen = 16

	// maxMeta bounds the tables, unpacked, which are held in memory.
	maxMeta = 256 << 20
	// maxNames bounds the names of all directories, and maxDepth how deep they are: a few
	// bytes of the tables may be listed many times.
	maxNames = 1 << 22
	maxDepth = 512
	maxName  = 256
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string {
	return "blocks compared, and files analyzed, at once (ChildAsync)"
}

// Sniff declines an image's own metadata child, which starts with its superblock.
func (Analyzer) Sniff(head []byte, size int64, hint reassemble.Hint) bool {
	_, err := parseSuper(head, size)
	return hint.Kind != KindMetadata && err == nil
}

type super struct {
	size                            int64 // of the image, without padding
	block                           int64
	fragments                       uint32
	options                         bool
	root                            uint64
	inodes, directories, fragmentAt int64
}

func parseSuper(b []byte, size int64) (super, error) {
	le := binary.LittleEndian
	if len(b) < superLen || string(b[:4]) != "hsqs" {
		return super{}, errors.New("no superblock")
	}
	s := super{
		size:        int64(le.Uint64(b[40:])),
		block:       int64(le.Uint32(b[12:])),
		fragments:   le.Uint32(b[16:]),
		options:     le.Uint16(b[24:])&hasOptions != 0,
		root:        le.Uint64(b[32:]),
		inodes:      int64(le.Uint64(b[64:])),
		directories: int64(le.Uint64(b[72:])),
		fragmentAt:  int64(le.Uint64(b[80:])),
	}
	switch log := le.Uint16(b[22:]); {
	case le.Uint16(b[28:]) != 4 || le.Uint16(b[30:]) != 0:
		return s, fmt.Errorf("version %d.%d", le.Uint16(b[28:]), le.Uint16(b[30:]))
	case le.Uint16(b[20:]) != zlibbed:
		return s, fmt.Errorf("compressor %d", le.Uint16(b[20:]))
	case log < 12 || log > 20 || s.block != 1<<log:
		return s, fmt.Errorf("blocks of %d bytes, 1<<%d", s.block, log)
	case s.size < superLen || s.size > size:
		return s, fmt.Errorf("%d bytes of %d", s.size, size)
	case s.inodes < superLen || s.inodes >= s.size || s.directories < superLen || s.directories >= s.size:
		return s, fmt.Errorf("tables at %d and %d", s.inodes, s.directories)
	case s.fragments > 0 && (s.fragmentAt < superLen || s.fragmentAt >= s.size):
		return s, fmt.Errorf("fragments at %d", s.fragmentAt)
	}
	return s, nil
}

// tables reads metadata blocks: up to 8 KiB each, of a length of 2 bytes and a zlib stream.
type tables struct {
	obj    io.ReaderAt
	size   int64
	inf    *zlib.Inflater
	blocks map[int64]metaBlock // by offset
	held   int64
}

type metaBlock struct {
	b    []byte
	next int64
}

func (t *tables) block(at int64) (metaBlock, error) {
	if b, ok := t.blocks[at]; ok {
		return b, nil
	}
	var h [2]byte
	if at < 0 || at > t.size-2 {
		return metaBlock{}, fmt.Errorf("a metadata block at %d", at)
	}
	if n, err := t.obj.ReadAt(h[:], at); n < 2 {
		return metaBlock{}, err
	}
	v := int64(binary.LittleEndian.Uint16(h[:]))
	n := v &^ metaStored
	b := metaBlock{next: at + 2 + n}
	if n == 0 || n > metaLen || b.next > t.size {
		return b, fmt.Errorf("a metadata block of %d bytes at %d", n, at)
	}
	b.b = make([]byte, n)
	if k, err := t.obj.ReadAt(b.b, at+2); int64(k) < n {
		return b, err
	}
	if v&metaStored == 0 {
		var ok bool
		if b.b, ok = t.inf.Inflate(nil, b.b, metaLen); !ok || len(b.b) == 0 {
			return b, fmt.Errorf("the metadata block at %d is no zlib stream", at)
		}
	}
	if t.held += int64(cap(b.b)) + 64; t.held > maxMeta {
		return b, errors.New("too many metadata blocks")
	}
	t.blocks[at] = b
	return b, nil
}

// cursor is a place in a table: off bytes into what the block at at holds.
type cursor struct {
	t   *tables
	at  int64
	off int
}

func (c *cursor) read(p []byte) error {
	for len(p) > 0 {
		b, err := c.t.block(c.at)
		if err != nil {
			return err
		}
		if c.off > len(b.b) {
			return fmt.Errorf("byte %d of the metadata block at %d", c.off, c.at)
		}
		n := copy(p, b.b[c.off:])
		p = p[n:]
		if c.off += n; len(p) > 0 {
			c.at, c.off = b.next, 0
		}
	}
	return nil
}

// block is a compressed block: a file's, or one of the ends of several.
type block struct {
	at     int64
	packed int
	stored bool
	// from is what of the files is in it: at first all, and once it is compared, if the op
	// makes it of them, just what it is made of.
	from []source
	same bool // the op does
}

// source is n bytes of a file from off on, which are at at in the block.
type source struct {
	f     *file
	off   int64
	at, n int
}

type name struct{ path, mode string }

type file struct {
	names  []name // more than one if it is linked, or its blocks are all another's too
	input  uint32 // once it is known
	size   int64
	blocks []*block // nil for one of zeros
	end    *block   // which holds what is left after blocks, from endAt on
	endAt  int
}

type image struct {
	super
	t         *tables
	fragments []*block
	blocks    map[int64]*block
	files     []*file
	empty     []reassemble.EmptyFile

	byInode map[uint64]*inode
	byPlace map[string]*file
	names   int
	total   int64
	params  zlib.Params
}

type inode struct {
	kind uint16 // 1 for a directory, 2 for a file
	mode string
	file *file // of a file with content
	// Of a directory:
	list   cursor
	n      int64
	listed bool
}

func read(ctx context.Context, obj io.ReaderAt, size int64) (*image, error) {
	b := make([]byte, min(size, superLen))
	if n, err := obj.ReadAt(b, 0); n < len(b) {
		return nil, err
	}
	s, err := parseSuper(b, size)
	if err != nil {
		return nil, err
	}
	inf, err := zlib.NewInflater()
	if err != nil {
		return nil, err
	}
	defer inf.Close()
	img := &image{super: s, t: &tables{obj: obj, size: s.size, inf: inf, blocks: map[int64]metaBlock{}},
		blocks: map[int64]*block{}, byInode: map[uint64]*inode{}, byPlace: map[string]*file{}}
	if img.params, err = img.settings(); err != nil {
		return nil, err
	}
	if err := img.readFragments(); err != nil {
		return nil, err
	}
	root, err := img.inode(s.root)
	if err != nil {
		return nil, err
	}
	if root.kind != 1 {
		return nil, errors.New("the root is no directory")
	}
	return img, img.walk(ctx, root, "", 0)
}

// block is the one at at, of a length as the tables have it.
func (img *image) block(at int64, v uint32) (*block, error) {
	n := int64(v &^ blockStored)
	if n == 0 || n > img.super.block || at < superLen || at > img.size-n {
		return nil, fmt.Errorf("a block of %d bytes at %d", n, at)
	}
	b := img.blocks[at]
	if b == nil {
		b = &block{at: at, packed: int(n), stored: v&blockStored != 0}
		img.blocks[at] = b
	}
	if b.packed != int(n) || b.stored != (v&blockStored != 0) {
		return nil, fmt.Errorf("two blocks at %d", at)
	}
	return b, nil
}

func (img *image) readFragments() error {
	le := binary.LittleEndian
	const each = metaLen / fragmentLen
	if int64(img.super.fragments) > maxMeta/fragmentLen {
		return fmt.Errorf("%d fragment blocks", img.super.fragments)
	}
	n := int(img.super.fragments)
	index := make([]byte, 8)
	entry := make([]byte, fragmentLen)
	var c cursor
	for i := range n {
		if i%each == 0 {
			at := img.fragmentAt + int64(i/each)*8
			if k, err := img.t.obj.ReadAt(index, at); k < len(index) {
				return cmp.Or(err, io.ErrUnexpectedEOF)
			}
			c = cursor{img.t, int64(le.Uint64(index)), 0}
		}
		if err := c.read(entry); err != nil {
			return err
		}
		b, err := img.block(int64(le.Uint64(entry)), le.Uint32(entry[8:]))
		if err != nil {
			return fmt.Errorf("fragment block %d: %w", i, err)
		}
		img.fragments = append(img.fragments, b)
	}
	return nil
}

// inode reads the inode ref is of: its metadata block's place in the table, and its own there.
func (img *image) inode(ref uint64) (*inode, error) {
	if in := img.byInode[ref]; in != nil {
		return in, nil
	}
	if ref>>48 != 0 {
		return nil, fmt.Errorf("inode %#x", ref)
	}
	le := binary.LittleEndian
	c := cursor{img.t, img.inodes + int64(ref>>16), int(ref & 0xffff)}
	h := make([]byte, 56)
	if err := c.read(h[:16]); err != nil {
		return nil, err
	}
	kind := le.Uint16(h)
	if kind < 1 || kind > 14 { // from 8 on, an extended one of the kind 7 before it
		return nil, fmt.Errorf("an inode of type %d", kind)
	}
	in := &inode{kind: (kind-1)%7 + 1, mode: strconv.FormatInt(int64(le.Uint16(h[2:])&0o7777), 8)}
	img.byInode[ref] = in
	h = h[16:]
	var start, size int64
	var fragment, endAt uint32
	switch kind {
	case 1:
		if err := c.read(h[:16]); err != nil {
			return nil, err
		}
		in.list = cursor{img.t, img.directories + int64(le.Uint32(h)), int(le.Uint16(h[10:]))}
		in.n = int64(le.Uint16(h[8:])) - 3
		return in, nil
	case 8:
		if err := c.read(h[:24]); err != nil {
			return nil, err
		}
		in.list = cursor{img.t, img.directories + int64(le.Uint32(h[8:])), int(le.Uint16(h[18:]))}
		in.n = int64(le.Uint32(h[4:])) - 3
		return in, nil
	case 2:
		if err := c.read(h[:16]); err != nil {
			return nil, err
		}
		start, fragment, endAt, size = int64(le.Uint32(h)), le.Uint32(h[4:]), le.Uint32(h[8:]), int64(le.Uint32(h[12:]))
	case 9:
		if err := c.read(h[:40]); err != nil {
			return nil, err
		}
		start, size, fragment, endAt = int64(le.Uint64(h)), int64(le.Uint64(h[8:])), le.Uint32(h[28:]), le.Uint32(h[32:])
	default:
		return in, nil
	}
	if size == 0 {
		return in, nil
	}
	// A few bytes may declare many.
	if size < 0 || size > 1<<41 {
		return nil, fmt.Errorf("a file of %d bytes", size)
	}
	if img.total += size; img.total > 1<<30 && img.total/256 > img.size {
		return nil, fmt.Errorf("%d bytes hold %d", img.size, img.total)
	}
	n := size / img.super.block
	left := size % img.super.block
	if fragment == none && left > 0 {
		n++
	}
	lens := make([]byte, 4*n)
	if err := c.read(lens); err != nil {
		return nil, err
	}
	place := string(le.AppendUint32(le.AppendUint32(le.AppendUint64(le.AppendUint64(slices.Clone(lens), uint64(start)), uint64(size)), fragment), endAt))
	if in.file = img.byPlace[place]; in.file != nil {
		return in, nil
	}
	f := &file{size: size, blocks: make([]*block, n)}
	at := start
	for i := range f.blocks {
		v := le.Uint32(lens[4*i:])
		if v&^blockStored == 0 {
			continue
		}
		b, err := img.block(at, v)
		if err != nil {
			return nil, err
		}
		f.blocks[i] = b
		off := int64(i) * img.super.block
		b.from = append(b.from, source{f: f, off: off, n: int(min(img.super.block, size-off))})
		at += int64(b.packed)
	}
	if fragment != none && left > 0 {
		if int64(fragment) >= int64(len(img.fragments)) || int64(endAt)+left > img.super.block {
			return nil, fmt.Errorf("%d bytes at %d of fragment block %d", left, endAt, fragment)
		}
		f.end, f.endAt = img.fragments[fragment], int(endAt)
		f.end.from = append(f.end.from, source{f: f, off: size - left, at: f.endAt, n: int(left)})
	}
	img.byPlace[place], in.file = f, f
	return in, nil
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
	le := binary.LittleEndian
	c, left := in.list, in.n
	h := make([]byte, 12)
	text := make([]byte, maxName)
	take := func(p []byte) error {
		if left -= int64(len(p)); left < 0 {
			return fmt.Errorf("%s: its list is cut short", at)
		}
		return c.read(p)
	}
	for left > 0 {
		if err := take(h); err != nil {
			return err
		}
		n, block := int64(le.Uint32(h))+1, le.Uint32(h[4:])
		for range n {
			if err := take(h[:8]); err != nil {
				return err
			}
			if le.Uint16(h[6:]) >= maxName {
				return fmt.Errorf("%s: a name of %d bytes", at, le.Uint16(h[6:]))
			}
			text := text[:le.Uint16(h[6:])+1]
			if err := take(text); err != nil {
				return err
			}
			s := string(text)
			if s == "." || s == ".." || strings.ContainsAny(s, "/\x00") {
				return fmt.Errorf("a file named %q", s)
			}
			if img.names++; img.names > maxNames {
				return errors.New("too many names")
			}
			p := path.Join(at, s)
			child, err := img.inode(uint64(block)<<16 | uint64(le.Uint16(h)))
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			switch {
			case child.kind == 1:
				if err := img.walk(ctx, child, p, depth+1); err != nil {
					return err
				}
			case child.kind == 2 && child.file == nil:
				img.empty = append(img.empty, reassemble.EmptyFile{Path: p, Mode: child.mode})
			case child.kind == 2:
				if len(child.file.names) == 0 {
					img.files = append(img.files, child.file)
				}
				child.file.names = append(child.file.names, name{p, child.mode})
			}
		}
	}
	return nil
}

// settings are what the image says its blocks were compressed with. Of the strategies it may
// say were tried on each block, only the default is: a block another suited better stays in
// the metadata child.
func (img *image) settings() (zlib.Params, error) {
	p := zlib.Params{Level: 9, WindowBits: 15, MemLevel: 8} // mksquashfs's
	if !img.options {
		return p, nil
	}
	b, err := img.t.block(superLen)
	if err != nil {
		return p, err
	}
	if len(b.b) != 8 {
		return p, fmt.Errorf("compressor options of %d bytes", len(b.b))
	}
	le := binary.LittleEndian
	p.Level, p.WindowBits = int(le.Uint32(b.b)), int(le.Uint16(b.b[4:]))
	if p.Level < 1 || p.Level > 9 || p.WindowBits < 8 || p.WindowBits > 15 {
		return p, fmt.Errorf("compressor options %d, %d", p.Level, p.WindowBits)
	}
	return p, nil
}

func (b *block) read(obj io.ReaderAt, inf *zlib.Inflater, most int64) (packed, plain []byte, err error) {
	packed = make([]byte, b.packed)
	if n, err := obj.ReadAt(packed, b.at); n < len(packed) {
		return nil, nil, cmp.Or(err, io.ErrUnexpectedEOF)
	}
	if b.stored {
		return packed, packed, nil
	}
	plain, ok := inf.Inflate(nil, packed, int(most))
	if !ok {
		return nil, nil, fmt.Errorf("the block at %d is no zlib stream", b.at)
	}
	return packed, plain, nil
}

// choose reduces b.from to what makes up its n bytes, each once: files may share an end. It
// reports whether that does.
func (b *block) choose(n int) (bool, error) {
	slices.SortStableFunc(b.from, func(x, y source) int { return cmp.Or(cmp.Compare(x.at, y.at), cmp.Compare(y.n, x.n)) })
	var from []source
	pos := 0
	for _, s := range b.from {
		if s.at+s.n > n {
			return false, fmt.Errorf("the block at %d holds %d bytes, not %d", b.at, n, s.at+s.n)
		}
		if s.at == pos {
			from = append(from, s)
			pos += s.n
		}
	}
	b.from = from
	return pos == n, nil
}

// compare finds which of bs, sorted, the op makes to the byte.
func compare(ctx context.Context, obj io.ReaderAt, bs []*block, most int64, p zlib.Params) error {
	var next atomic.Int64
	g, ctx := errgroup.WithContext(ctx)
	for range min(runtime.GOMAXPROCS(0), len(bs)) {
		g.Go(func() error {
			inf, err := zlib.NewInflater()
			if err != nil {
				return err
			}
			defer inf.Close()
			def, err := zlib.NewDeflater(p)
			if err != nil {
				return err
			}
			defer def.Close()
			var again []byte
			for {
				i := int(next.Add(1)) - 1
				if i >= len(bs) {
					return nil
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				b := bs[i]
				packed, plain, err := b.read(obj, inf, most)
				if err != nil {
					return err
				}
				if b.same, err = b.choose(len(plain)); err != nil {
					return err
				}
				if b.same && !b.stored {
					if again, err = def.Deflate(ctx, again[:0], plain); err != nil {
						return err
					}
					b.same = bytes.Equal(again, packed)
				}
			}
		})
	}
	return g.Wait()
}

// plains keeps the last blocks read: one of files' ends is read for each of them.
type plains struct {
	obj  io.ReaderAt
	most int64

	mu     sync.Mutex
	kept   map[*block]*plain
	order  []*block
	idle   []*zlib.Inflater
	closed bool
}

type plain struct {
	once sync.Once
	b    []byte
	err  error
}

func (ps *plains) get(b *block) ([]byte, error) {
	ps.mu.Lock()
	p := ps.kept[b]
	if p == nil {
		p = new(plain)
		if len(ps.order) >= 4*runtime.GOMAXPROCS(0) {
			delete(ps.kept, ps.order[0])
			ps.order = ps.order[1:]
		}
		ps.kept[b] = p
		ps.order = append(ps.order, b)
	}
	ps.mu.Unlock()
	p.once.Do(func() {
		var inf *zlib.Inflater
		if inf, p.err = ps.inflater(); p.err == nil {
			_, p.b, p.err = b.read(ps.obj, inf, ps.most)
			ps.release(inf)
		}
	})
	return p.b, p.err
}

func (ps *plains) inflater() (*zlib.Inflater, error) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if n := len(ps.idle); n > 0 {
		inf := ps.idle[n-1]
		ps.idle = ps.idle[:n-1]
		return inf, nil
	}
	return zlib.NewInflater()
}

func (ps *plains) release(inf *zlib.Inflater) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.closed {
		inf.Close()
		return
	}
	ps.idle = append(ps.idle, inf)
}

// close frees the inflaters. Children may still be read, as when an analysis fails.
func (ps *plains) close() {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, inf := range ps.idle {
		inf.Close()
	}
	ps.idle, ps.closed = nil, true
}

// contents reads a file's bytes: its blocks unpacked, zeros where it has none.
type contents struct {
	ps    *plains
	f     *file
	block int64
}

func (c contents) ReadAt(p []byte, off int64) (int, error) {
	for done := 0; done < len(p); {
		at := off + int64(done)
		if at >= c.f.size {
			return done, io.EOF
		}
		i, skip := at/c.block, at%c.block
		out := p[done:]
		out = out[:min(int64(len(out)), c.block-skip, c.f.size-at)]
		b := c.f.end
		if i < int64(len(c.f.blocks)) {
			b = c.f.blocks[i]
		} else {
			skip += int64(c.f.endAt)
		}
		if b == nil {
			clear(out)
		} else {
			plain, err := c.ps.get(b)
			if err != nil {
				return done, err
			}
			if skip+int64(len(out)) > int64(len(plain)) {
				return done, fmt.Errorf("the block at %d holds %d bytes", b.at, len(plain))
			}
			copy(out, plain[skip:])
		}
		done += len(out)
	}
	return len(p), nil
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	if p, err := verity.Propose(ctx, obj, emit); p != nil || err != nil {
		return p, err
	}
	img, err := read(ctx, obj, obj.Size())
	if err != nil {
		return nil, err
	}
	if len(img.files) == 0 {
		return nil, errors.New("no regular files")
	}
	var blocks []*block
	for _, b := range img.blocks {
		if len(b.from) > 0 {
			blocks = append(blocks, b)
		}
	}
	slices.SortFunc(blocks, func(a, b *block) int { return cmp.Compare(a.at, b.at) })
	if err := compare(ctx, obj, blocks, img.super.block, img.params); err != nil {
		return nil, err
	}

	// Inputs 0 and 1 are the metadata child and the runs, known last.
	inputs := make([]reassemble.InputSpec, 2, 2+len(img.files))
	var entries []reassemble.Entry
	ps := &plains{obj: obj, most: img.super.block, kept: map[*block]*plain{}}
	defer ps.close()
	waits := make([]func() (reassemble.InputSpec, error), len(img.files))
	for i, f := range img.files {
		waits[i] = emit.ChildAsync(io.NewSectionReader(contents{ps, f, img.super.block}, 0, f.size), reassemble.Hint{Path: f.names[0].path})
		f.input = uint32(len(inputs) + i)
		for _, n := range f.names {
			entries = append(entries, reassemble.Entry{Input: int(f.input), Path: n.path, Mode: n.mode})
		}
	}
	for i, wait := range waits {
		in, err := wait()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", img.files[i].names[0].path, err)
		}
		inputs = append(inputs, in)
	}

	var runs []zlibblocks.Run
	var rest []reassemble.Piece
	pos := int64(0)
	for _, b := range blocks {
		if !b.same || b.at < pos {
			continue
		}
		r := zlibblocks.Run{Off: b.at}
		if !b.stored {
			r.Packed = uint32(b.packed)
		}
		for _, s := range b.from {
			r.From = append(r.From, zlibblocks.Source{Off: s.off, Input: s.f.input, Len: uint32(s.n)})
		}
		runs = append(runs, r)
		rest = append(rest, reassemble.Piece{Off: pos, Len: b.at - pos})
		pos = b.at + int64(b.packed)
	}
	rest = append(rest, reassemble.Piece{Off: pos, Len: obj.Size() - pos})
	meta := reassemble.NewPieces(obj, rest)
	hint := reassemble.Hint{Path: obj.Hint().Path + "#" + KindMetadata, Kind: KindMetadata, Synthetic: true}
	if inputs[0], err = emit.Child(io.NewSectionReader(meta, 0, meta.Size()), hint); err != nil {
		return nil, err
	}
	entries = append(entries, reassemble.Entry{Input: 0, Path: hint.Path, Kind: hint.Kind})
	if inputs[1], err = emit.Raw(bytes.NewReader(zlibblocks.EncodeRuns(runs))); err != nil {
		return nil, err
	}
	return &reassemble.Proposal{Op: zlibblocks.ID, Params: img.params, Inputs: inputs, Entries: entries, Empty: img.empty}, nil
}
