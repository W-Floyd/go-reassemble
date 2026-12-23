// Package ubifs decomposes UBIFS images (a UBI volume's, or what mkfs.ubifs writes) into their
// regular files, as an lzoblocks@1 of the files' blocks and the rest of the image: its nodes'
// headers, inodes, directories and index, and every block LZO1X-999 does not compress to the
// same bytes (zlib and zstd blocks, those the kernel wrote, those written again since), go
// into one metadata child.
package ubifs

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/W-Floyd/go-lzo/lzo1x"
	"github.com/klauspost/compress/flate"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/lzoblocks"
)

var ID = reassemble.OpID{Name: "ubifs", Version: 1}

// KindMetadata marks the child holding what of an image is no file's, as ext4's does.
const KindMetadata = "ubifs-metadata"

const (
	magic     = 0x06101831
	headerLen = 24
	dataLen   = 48 // of a data node's header
	dentryLen = 56
	inodeLen  = 160
	superLen  = 4096

	blockSize = 4096
	minLEB    = 15 << 10
	maxLEB    = 16 << 20
	rootInode = 1
	encrypted = 0x10 // a superblock flag

	sIFMT, sIFREG, sIFDIR = 0o170000, 0o100000, 0o040000
	sModeMask             = 0o7777
)

// A node's type.
const (
	inodeNode  = 0
	dataNode   = 1
	dentryNode = 2
	truncNode  = 4
	superNode  = 6
)

// How a data node is compressed.
const (
	stored = iota
	lzoed
	deflated
	zstded
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string {
	return "blocks compared, and files analyzed, at once (ChildAsync)"
}

// Sniff declines an image's own metadata child, which starts with its superblock.
func (Analyzer) Sniff(head []byte, size int64, hint reassemble.Hint) bool {
	le := binary.LittleEndian
	return hint.Kind != KindMetadata && len(head) >= headerLen && size > superLen &&
		le.Uint32(head) == magic && head[20] == superNode && le.Uint32(head[16:]) == superLen
}

type inode struct {
	seq  uint64
	size int64
	mode uint32
}

type dentry struct {
	seq    uint64
	inode  uint64
	parent uint32
	name   string
}

// block is a data node: n bytes of a file, packed to the payload at at.
type block struct {
	seq    uint64
	at     int64
	packed int
	n      int
	how    uint16
	// same says the op makes its payload of what it holds.
	same bool
}

type truncation struct {
	seq  uint64
	from uint32 // the first block cut off
}

type image struct {
	inodes  map[uint32]inode
	entries map[uint32]map[string]dentry // by parent
	blocks  map[uint32]map[uint32]*block // by inode
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	img, err := scan(ctx, obj, obj.Size())
	if err != nil {
		return nil, err
	}
	files, empty, err := img.files(obj.Size())
	if err != nil {
		return nil, err
	}
	if len(files) == 0 && len(empty) == 0 {
		return nil, errors.New("no regular files")
	}
	level, err := compare(ctx, obj, files)
	if err != nil {
		return nil, err
	}

	// Inputs 0 and 1 are the metadata child and the runs, known last.
	inputs := make([]reassemble.InputSpec, 2, 2+len(files))
	var entries []reassemble.Entry
	var runs []lzoblocks.Run
	waits := make([]func() (reassemble.InputSpec, error), len(files))
	for i, f := range files {
		waits[i] = emit.ChildAsync(io.NewSectionReader(&contents{obj, f.blocks}, 0, f.size), reassemble.Hint{Path: f.names[0]})
		in := len(inputs) + i
		for _, name := range f.names {
			entries = append(entries, reassemble.Entry{Input: in, Path: name, Mode: f.mode})
		}
		for n, b := range f.blocks {
			if !b.same {
				continue
			}
			r := lzoblocks.Run{Off: b.at, InputOff: int64(n) * blockSize, Input: uint32(in), Len: uint32(b.n)}
			if b.how == lzoed {
				r.Packed = uint32(b.packed)
			}
			runs = append(runs, r)
		}
	}
	for i, wait := range waits {
		in, err := wait()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", files[i].names[0], err)
		}
		inputs = append(inputs, in)
	}
	slices.SortFunc(runs, func(a, b lzoblocks.Run) int { return cmp.Compare(a.Off, b.Off) })

	var rest []reassemble.Piece
	pos := int64(0)
	for _, r := range runs {
		rest = append(rest, reassemble.Piece{Off: pos, Len: r.Off - pos})
		pos = r.Off + int64(cmp.Or(r.Packed, r.Len))
	}
	rest = append(rest, reassemble.Piece{Off: pos, Len: obj.Size() - pos})
	meta := reassemble.NewPieces(obj, rest)
	hint := reassemble.Hint{Path: obj.Hint().Path + "#" + KindMetadata, Kind: KindMetadata, Synthetic: true}
	if inputs[0], err = emit.Child(io.NewSectionReader(meta, 0, meta.Size()), hint); err != nil {
		return nil, err
	}
	entries = append(entries, reassemble.Entry{Input: 0, Path: hint.Path, Kind: hint.Kind})
	if inputs[1], err = emit.Raw(bytes.NewReader(lzoblocks.EncodeRuns(runs))); err != nil {
		return nil, err
	}
	return &reassemble.Proposal{Op: lzoblocks.ID, Params: lzoblocks.Params{Level: level}, Inputs: inputs, Entries: entries, Empty: empty}, nil
}

// scan reads every node of an image, keeping the latest of each inode, name and block, as the
// kernel does to rebuild a lost index: the index itself lacks what the journal holds.
func scan(ctx context.Context, obj io.ReaderAt, size int64) (*image, error) {
	le := binary.LittleEndian
	super := make([]byte, superLen)
	if _, err := obj.ReadAt(super, 0); err != nil && err != io.EOF {
		return nil, err
	}
	if len(node(super)) != superLen || super[20] != superNode {
		return nil, errors.New("no superblock")
	}
	if le.Uint32(super[28:])&encrypted != 0 {
		return nil, errors.New("encrypted")
	}
	leb := int64(le.Uint32(super[36:]))
	if leb < minLEB || leb > maxLEB || leb%8 != 0 {
		return nil, fmt.Errorf("eraseblocks of %d bytes", leb)
	}
	img := &image{map[uint32]inode{}, map[uint32]map[string]dentry{}, map[uint32]map[uint32]*block{}}
	cuts := map[uint32][]truncation{}
	buf := make([]byte, leb)
	for start := int64(0); start < size; start += leb {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b := buf[:min(leb, size-start)]
		if _, err := obj.ReadAt(b, start); err != nil && err != io.EOF {
			return nil, err
		}
		for off := 0; off+headerLen <= len(b); {
			n := node(b[off:])
			if n == nil {
				off += 8
				continue
			}
			img.add(n, start+int64(off), cuts)
			off += (len(n) + 7) &^ 7
		}
	}
	for ino, ts := range cuts {
		maps.DeleteFunc(img.blocks[ino], func(n uint32, b *block) bool {
			return slices.ContainsFunc(ts, func(t truncation) bool { return b.seq < t.seq && n >= t.from })
		})
	}
	return img, nil
}

// node is the node b starts with, nil if none.
func node(b []byte) []byte {
	le := binary.LittleEndian
	if len(b) < headerLen || le.Uint32(b) != magic {
		return nil
	}
	n := le.Uint32(b[16:])
	if n < headerLen || int64(n) > int64(len(b)) || ^crc32.ChecksumIEEE(b[8:n]) != le.Uint32(b[4:]) {
		return nil
	}
	return b[:n]
}

func (img *image) add(n []byte, at int64, cuts map[uint32][]truncation) {
	le := binary.LittleEndian
	seq := le.Uint64(n[8:])
	switch kind := n[20]; {
	case kind == inodeNode && len(n) >= inodeLen:
		ino := le.Uint32(n[24:])
		if old, ok := img.inodes[ino]; !ok || seq > old.seq {
			img.inodes[ino] = inode{seq, int64(le.Uint64(n[48:])), le.Uint32(n[104:])}
		}
	case kind == dentryNode && len(n) > dentryLen:
		l := int(le.Uint16(n[50:]))
		if dentryLen+l > len(n) {
			return
		}
		d := dentry{seq, le.Uint64(n[40:]), le.Uint32(n[24:]), string(n[dentryLen:][:l])}
		if img.entries[d.parent] == nil {
			img.entries[d.parent] = map[string]dentry{}
		}
		if old, ok := img.entries[d.parent][d.name]; !ok || seq > old.seq {
			img.entries[d.parent][d.name] = d // of inode 0 if it was removed
		}
	case kind == dataNode && len(n) > dataLen:
		ino, num := le.Uint32(n[24:]), le.Uint32(n[28:])&(1<<29-1)
		if img.blocks[ino] == nil {
			img.blocks[ino] = map[uint32]*block{}
		}
		if old, ok := img.blocks[ino][num]; !ok || seq > old.seq {
			img.blocks[ino][num] = &block{seq: seq, at: at + dataLen, packed: len(n) - dataLen, n: int(le.Uint32(n[40:])), how: le.Uint16(n[44:])}
		}
	case kind == truncNode && len(n) >= 56:
		ino, to := le.Uint32(n[24:]), le.Uint64(n[48:])
		if to < 1<<41 {
			cuts[ino] = append(cuts[ino], truncation{seq, uint32((to + blockSize - 1) / blockSize)})
		}
	}
}

type file struct {
	names  []string // more than one if it is hard-linked
	mode   string
	size   int64
	blocks map[uint32]*block
}

// files are the regular files the directories list, by name.
func (img *image) files(imageSize int64) (fs []*file, empty []reassemble.EmptyFile, _ error) {
	byInode := map[uint32]*file{}
	seen := map[uint32]bool{rootInode: true}
	var total int64
	var walk func(dir uint32, at string) error
	walk = func(dir uint32, at string) error {
		for _, name := range slices.Sorted(maps.Keys(img.entries[dir])) {
			d := img.entries[dir][name]
			ino := uint32(d.inode)
			in, ok := img.inodes[ino]
			if d.inode == 0 || uint64(ino) != d.inode || !ok {
				continue
			}
			if name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
				return fmt.Errorf("a file named %q", name)
			}
			p := path.Join(at, name)
			switch in.mode & sIFMT {
			case sIFDIR:
				if seen[ino] {
					return fmt.Errorf("%s: a directory listed twice", p)
				}
				seen[ino] = true
				if err := walk(ino, p); err != nil {
					return err
				}
			case sIFREG:
				mode := strconv.FormatInt(int64(in.mode&sModeMask), 8)
				if in.size == 0 {
					empty = append(empty, reassemble.EmptyFile{Path: p, Mode: mode})
					continue
				}
				if f := byInode[ino]; f != nil {
					f.names = append(f.names, p)
					continue
				}
				if in.size < 0 || in.size > 1<<41 {
					return fmt.Errorf("%s: a file of %d bytes", p, in.size)
				}
				// A few bytes may declare many.
				if total += in.size; total > 1<<30 && total/256 > imageSize {
					return fmt.Errorf("%d bytes hold %d", imageSize, total)
				}
				f := &file{names: []string{p}, mode: mode, size: in.size, blocks: img.blocks[ino]}
				maps.DeleteFunc(f.blocks, func(n uint32, _ *block) bool { return int64(n)*blockSize >= in.size })
				byInode[ino] = f
				fs = append(fs, f)
			}
		}
		return nil
	}
	return fs, empty, walk(rootInode, "")
}

// levels are LZO1X-999's, mkfs.ubifs's first.
var levels = []int{8, 9, 7, 6, 5, 4, 3, 2, 1}

// compare finds which of the files' blocks the op makes to the byte, and at which level.
func compare(ctx context.Context, obj io.ReaderAt, files []*file) (level int, _ error) {
	var all, packed []*block
	for _, f := range files {
		for n, b := range f.blocks {
			switch {
			case int64(n)*blockSize+int64(b.n) > f.size:
				// Cut short without being written again: the file has less than it holds.
			case b.how == lzoed:
				packed = append(packed, b)
				all = append(all, b)
			default:
				all = append(all, b)
			}
		}
	}
	slices.SortFunc(packed, func(a, b *block) int { return cmp.Compare(a.at, b.at) })
	slices.SortFunc(all, func(a, b *block) int { return cmp.Compare(a.at, b.at) })

	// The level most of a sample was packed at.
	const sample = 64
	var some []*block
	for i := range min(sample, len(packed)) {
		some = append(some, packed[i*len(packed)/min(sample, len(packed))])
	}
	level, most := levels[0], int64(0)
	for _, l := range levels {
		if len(some) == 0 {
			break
		}
		same, err := match(ctx, obj, some, l)
		if err != nil {
			return 0, err
		}
		if same > most {
			level, most = l, same
		}
		if same == int64(len(some)) {
			break
		}
	}
	_, err := match(ctx, obj, all, level)
	return level, err
}

// match sets same of each of bs at level, and counts them.
func match(ctx context.Context, obj io.ReaderAt, bs []*block, level int) (int64, error) {
	var next, same atomic.Int64
	const batch = 64
	g, ctx := errgroup.WithContext(ctx)
	for range min(runtime.GOMAXPROCS(0), len(bs)/batch+1) {
		g.Go(func() error {
			var payload, again []byte
			plain := make([]byte, blockSize)
			for {
				i := int(next.Add(batch)) - batch
				if i >= len(bs) {
					return nil
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				for _, b := range bs[i:min(i+batch, len(bs))] {
					var err error
					if payload, err = b.read(obj, payload, plain); err != nil {
						return err
					}
					b.same = b.how == stored
					if b.how == lzoed {
						again = lzo1x.Compress(again[:0], plain[:b.n], level)
						b.same = bytes.Equal(again, payload)
					}
					if b.same {
						same.Add(1)
					}
				}
			}
		})
	}
	err := g.Wait()
	return same.Load(), err
}

var unzstd = sync.OnceValue(func() *zstd.Decoder {
	d, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(1<<20))
	if err != nil {
		panic(err)
	}
	return d
})

// read reads b's payload, in buf if it has room, and unpacks it to plain, of blockSize.
func (b *block) read(obj io.ReaderAt, buf, plain []byte) (payload []byte, err error) {
	if b.n < 1 || b.n > blockSize {
		return nil, fmt.Errorf("the block at %d is of %d bytes", b.at, b.n)
	}
	payload = slices.Grow(buf[:0], b.packed)[:b.packed]
	if n, err := obj.ReadAt(payload, b.at); n < len(payload) {
		return nil, cmp.Or(err, io.ErrUnexpectedEOF)
	}
	var n int
	switch b.how {
	case stored:
		n = len(payload)
		copy(plain, payload)
	case lzoed:
		// plain's spare capacity may be payload.
		var out []byte
		out, err = lzo1x.Decompress(plain[:0:len(plain)], payload, len(plain))
		n = len(out)
	case deflated:
		n, err = io.ReadFull(flate.NewReader(bytes.NewReader(payload)), plain)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = nil
		}
	case zstded:
		var out []byte
		out, err = unzstd().DecodeAll(payload, nil)
		n = len(out)
		copy(plain, out)
	default:
		err = fmt.Errorf("compression %d", b.how)
	}
	if err == nil && n != b.n {
		err = fmt.Errorf("%d bytes, not %d", n, b.n)
	}
	if err != nil {
		return nil, fmt.Errorf("the block at %d: %w", b.at, err)
	}
	return payload, nil
}

// contents reads a file's bytes: its blocks unpacked, zeros where it has none.
type contents struct {
	obj    io.ReaderAt
	blocks map[uint32]*block
}

func (c *contents) ReadAt(p []byte, off int64) (int, error) {
	buf, free := reassemble.Buffer(2 * blockSize)
	defer free()
	plain, payload := buf[:blockSize], buf[blockSize:]
	for done := 0; done < len(p); {
		at := off + int64(done)
		n := 0
		if b := c.blocks[uint32(at/blockSize)]; b != nil {
			if _, err := b.read(c.obj, payload, plain); err != nil {
				return done, err
			}
			n = b.n
		}
		clear(plain[n:])
		done += copy(p[done:], plain[at%blockSize:])
	}
	return len(p), nil
}
