// Package squashfs decomposes squashfs images (version 4.0, zlib or zstd) into their regular
// files, as a zlibblocks@1 or zstdblocks@1 of the files' blocks, those of many files' ends
// included, and the rest of the image: its superblock and tables, and every block those do not
// compress to the same bytes, go into one metadata child.
package squashfs

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"sync/atomic"

	gosquashfs "github.com/W-Floyd/go-squashfs"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/verity"
	"github.com/W-Floyd/go-reassemble/internal/blockpack"
	"github.com/W-Floyd/go-reassemble/ops/zlibblocks"
	"github.com/W-Floyd/go-reassemble/ops/zstdblocks"
)

var ID = reassemble.OpID{Name: "squashfs", Version: 3} // 2 takes verity data off, 3 opens zstd images

// KindMetadata marks the child holding what of an image is no file's, as ext4's does.
const KindMetadata = "squashfs-metadata"

// zlibPace and zstdPace are about how many bytes a second all cores compress together, at mksquashfs's
// level 9 and at 19.
const (
	zlibPace = 68e6
	zstdPace = 50e6
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

// SniffVersion 2 is for zstd images.
func (Analyzer) SniffVersion() int { return 2 }

func (Analyzer) Parallel() string {
	return "blocks compared, and files analyzed, at once (ChildAsync)"
}

// Sniff declines an image's own metadata child, which starts with its superblock.
func (Analyzer) Sniff(head []byte, size int64, hint reassemble.Hint) bool {
	_, err := gosquashfs.Parse(head, size)
	return hint.Kind != KindMetadata && err == nil
}

// block is a block of files, and what of them is in it.
type block struct {
	gosquashfs.Block
	from []source
	same bool // the op makes it of them
}

// source is n bytes of a file from off on, which are at at in the block.
type source struct {
	f          *file
	off, at, n int64
}

type name struct{ path, mode string }

type file struct {
	*gosquashfs.File
	names []name // more than one if it is linked, or its blocks are all another's too
	input uint32 // once it is known
}

type image struct {
	blocks []*block // in order
	files  []*file
	empty  []reassemble.EmptyFile
	plain  int64 // what blocks hold, about: files may share them
}

func read(ctx context.Context, fs *gosquashfs.FS) (*image, error) {
	bs, err := fs.Blocks()
	if err != nil {
		return nil, err
	}
	img := &image{}
	blocks := map[int64]*block{}
	for _, b := range bs {
		blocks[b.Off] = &block{Block: b}
		img.blocks = append(img.blocks, blocks[b.Off])
	}
	byPlace := map[string]*file{}
	var total int64
	var place []byte
	return img, fs.Walk(func(e *gosquashfs.File) error {
		if err := ctx.Err(); err != nil || !e.IsRegular() {
			return err
		}
		n := name{e.Path, strconv.FormatInt(int64(e.Mode&0o7777), 8)}
		if e.Size == 0 {
			img.empty = append(img.empty, reassemble.EmptyFile{Path: n.path, Mode: n.mode})
			return nil
		}
		place = place[:0]
		for b := range e.Blocks() {
			place = fmt.Appendf(place, "%d %d %d,", b.Off, b.At, b.Len)
		}
		f := byPlace[string(place)]
		if f != nil {
			f.names = append(f.names, n)
			return nil
		}
		// A few bytes may declare many.
		if total += e.Size; total < 0 || total > 1<<30 && total/256 > fs.Size {
			return fmt.Errorf("%d bytes hold %d", fs.Size, total)
		}
		f = &file{File: e, names: []name{n}}
		byPlace[string(place)] = f
		img.files = append(img.files, f)
		off := int64(0)
		for b := range e.Blocks() {
			if b.Off >= 0 {
				to := blocks[b.Off]
				img.plain += b.Len
				to.from = append(to.from, source{f: f, off: off, at: b.At, n: b.Len})
			}
			off += b.Len
		}
		return nil
	})
}

// choose reduces b.from to what makes up its n bytes, each once: files may share an end. It
// reports whether that does.
func (b *block) choose(n int64) (bool, error) {
	slices.SortStableFunc(b.from, func(x, y source) int { return cmp.Or(cmp.Compare(x.at, y.at), cmp.Compare(y.n, x.n)) })
	var from []source
	pos := int64(0)
	for _, s := range b.from {
		if s.at+s.n > n {
			return false, fmt.Errorf("the block at %d holds %d bytes, not %d", b.Off, n, s.at+s.n)
		}
		if s.at == pos {
			from = append(from, s)
			pos += s.n
		}
	}
	b.from = from
	return pos == n, nil
}

// compare finds which of the image's blocks the op it gives makes to the byte.
func (img *image) compare(ctx context.Context, fs *gosquashfs.FS, size int64) (op reassemble.OpID, params any, err error) {
	bs := make([]gosquashfs.Block, len(img.blocks))
	for i, b := range img.blocks {
		bs[i] = b.Block
	}
	// It was read, and nothing done: what takes long is to compress all it holds.
	reassemble.ReportBehind(ctx, 0, size)
	pace := int64(zlibPace)
	if fs.Compressor == gosquashfs.Zstd {
		pace = zstdPace
	}
	reassemble.ReportCost(ctx, img.plain*reassemble.UsualPace/pace)
	var packed int64
	for _, b := range bs {
		packed += b.Packed
	}
	var done atomic.Int64
	e, made, err := fs.Find(gosquashfs.WithProgress(ctx, func(n int64) {
		reassemble.ReportBehind(ctx, int64(float64(size)*float64(min(done.Add(n), packed))/float64(packed)), size)
	}), bs)
	reassemble.ReportBehind(ctx, size, size)
	if err != nil {
		return op, nil, err
	}
	for i, b := range img.blocks {
		whole, err := b.choose(made[i].Len)
		if err != nil {
			return op, nil, err
		}
		b.same = whole && made[i].Same
	}
	if e.Compressor == gosquashfs.Zstd {
		return zstdblocks.ID, zstdblocks.Params{Release: e.Release, Level: e.Level}, nil
	}
	return zlibblocks.ID, zlibblocks.Params{Level: e.Level, WindowBits: e.WindowBits, MemLevel: 8}, nil
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	if p, err := verity.Propose(ctx, obj, emit); p != nil || err != nil {
		return p, err
	}
	fs, err := gosquashfs.Open(obj, obj.Size())
	if err != nil {
		return nil, err
	}
	img, err := read(ctx, fs)
	if err != nil {
		return nil, err
	}
	if len(img.files) == 0 {
		return nil, errors.New("no regular files")
	}
	op, params, err := img.compare(ctx, fs, obj.Size())
	if err != nil {
		return nil, err
	}

	// Inputs 0 and 1 are the metadata child and the runs, known last.
	inputs := make([]reassemble.InputSpec, 2, 2+len(img.files))
	var entries []reassemble.Entry
	waits := make([]func() (reassemble.InputSpec, error), len(img.files))
	for i, f := range img.files {
		r, err := f.Open()
		if err != nil {
			return nil, err
		}
		waits[i] = emit.ChildAsync(r, reassemble.Hint{Path: f.names[0].path})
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

	var runs []blockpack.Run
	var rest []reassemble.Piece
	pos := int64(0)
	for _, b := range img.blocks {
		if !b.same || b.Off < pos {
			continue
		}
		r := blockpack.Run{Off: b.Off}
		if !b.Stored {
			r.Packed = uint32(b.Packed)
		}
		for _, s := range b.from {
			r.From = append(r.From, blockpack.Source{Off: s.off, Input: s.f.input, Len: uint32(s.n)})
		}
		runs = append(runs, r)
		rest = append(rest, reassemble.Piece{Off: pos, Len: b.Off - pos})
		pos = b.Off + b.Packed
	}
	rest = append(rest, reassemble.Piece{Off: pos, Len: obj.Size() - pos})
	meta := reassemble.NewPieces(obj, rest)
	hint := reassemble.Hint{Path: obj.Hint().Path + "#" + KindMetadata, Kind: KindMetadata, Synthetic: true}
	if inputs[0], err = emit.Child(io.NewSectionReader(meta, 0, meta.Size()), hint); err != nil {
		return nil, err
	}
	entries = append(entries, reassemble.Entry{Input: 0, Path: hint.Path, Kind: hint.Kind})
	if inputs[1], err = emit.Raw(bytes.NewReader(blockpack.EncodeRuns(runs))); err != nil {
		return nil, err
	}
	return &reassemble.Proposal{Op: op, Params: params, Inputs: inputs, Entries: entries, Empty: img.empty}, nil
}
