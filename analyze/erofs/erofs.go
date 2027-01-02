// Package erofs decomposes EROFS images, as Android's and other read-only partitions are, into
// their regular files, as an lz4blocks@1 of the files' blocks and the rest of the image: its
// superblock, inodes and directories, and every block the LZ4 library does not compress to the
// same bytes, go into one metadata child. Which release of the library made them, and its
// level, is found by trying them on some.
//
// Images compressed otherwise than by LZ4, and those that pack the ends of files together or
// into their inodes, deduplicate parts of blocks, or have them at the start of their clusters
// (for Linux before 5.3), are refused.
package erofs

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	golz4 "github.com/W-Floyd/go-lz4/lz4"
	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/verity"
	"github.com/W-Floyd/go-reassemble/ops/lz4"
	"github.com/W-Floyd/go-reassemble/ops/lz4blocks"
)

var ID = reassemble.OpID{Name: "erofs", Version: 2} // 2 takes verity data off

// KindMetadata marks the child holding what of an image is no file's, as ext4's does.
const KindMetadata = "erofs-metadata"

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

// block is an extent compressed, once if files share it.
type block struct {
	f *file
	extent
	lead  int   // zeros before what it is compressed to
	ahead int64 // as lz4blocks.Run has it
	same  bool  // the op makes it to the byte
}

// packed reads what e is compressed to, without the zeros before it.
func (img *image) packed(e extent) ([]byte, error) {
	b, err := img.read(e.at, int64(e.packed))
	if err != nil {
		return nil, err
	}
	if b = bytes.TrimLeft(b, "\x00"); len(b) == 0 {
		return nil, fmt.Errorf("the block at %d is empty", e.at)
	}
	return b, nil
}

func (img *image) unpack(e extent) (packed, plain []byte, err error) {
	if packed, err = img.packed(e); err != nil {
		return nil, nil, err
	}
	plain, err = golz4.Decompress(make([]byte, 0, e.n), packed, int(e.n))
	if err != nil || int64(len(plain)) != e.n {
		return nil, nil, fmt.Errorf("the block at %d holds %d bytes, not %d: %w", e.at, len(plain), e.n, cmp.Or(err, io.ErrUnexpectedEOF))
	}
	return packed, plain, nil
}

// aheads are how many bytes after what a block holds are tried as what its compressor saw: of
// 5,153 blocks of 4 KiB, 4,925 need none, all but one 64, and that one under 256.
var aheads = []int64{0, 64, 1 << 10, 64 << 10}

// check finds whether e makes b, and with how much ahead. It does not once ctx is done.
func (b *block) check(ctx context.Context, e lz4.Encoder, packed, plain []byte) bool {
	last := int64(-1)
	for _, n := range aheads {
		if n = min(n, int64(len(plain))-b.n); n == last {
			break
		}
		last = n
		if again, _, err := e.Fill(ctx, nil, plain[:b.n+n], b.extent.packed); err == nil && bytes.Equal(again, packed) {
			b.ahead, b.lead, b.same = n, b.extent.packed-len(packed), true
			return true
		}
	}
	return false
}

// each calls fn with each of bs, on every core, with what it is compressed to, and what it
// holds with what of its file follows, as much as aheads go.
func (img *image) each(ctx context.Context, bs []*block, fn func(b *block, packed, plain []byte)) error {
	const batch = 64 // of one file, mostly: what follows a block is the next one's
	var next atomic.Int64
	g, ctx := errgroup.WithContext(ctx)
	for range min(runtime.GOMAXPROCS(0), len(bs)/batch+1) {
		g.Go(func() error {
			var packed, plains [batch]([]byte)
			for {
				from := int(next.Add(batch)) - batch
				if from >= len(bs) {
					return ctx.Err() // fn may have given up
				}
				bs := bs[from:min(len(bs), from+batch)]
				if err := ctx.Err(); err != nil {
					return err
				}
				for i, b := range bs {
					var err error
					if packed[i], plains[i], err = img.unpack(b.extent); err != nil {
						return fmt.Errorf("%s: %w", b.f.names[0].path, err)
					}
				}
				for i, b := range bs {
					plain := slices.Clone(plains[i])
					want := min(b.f.size, b.off+b.n+aheads[len(aheads)-1])
					for k := i + 1; k < len(bs) && bs[k].f == b.f && bs[k].off == b.off+int64(len(plain)) && b.off+int64(len(plain)) < want; k++ {
						plain = append(plain, plains[k]...)
					}
					if at := b.off + int64(len(plain)); at < want {
						n := len(plain)
						plain = append(plain, make([]byte, want-at)...)
						if _, err := (contents{img, b.f, nil}).ReadAt(plain[n:], at); err != nil {
							return fmt.Errorf("%s: %w", b.f.names[0].path, err)
						}
					}
					fn(b, packed[i], plain[:want-b.off])
				}
			}
		})
	}
	return g.Wait()
}

// samples is how many blocks each library is tried on.
const samples = 64

// libraries are those that make different blocks, likely ones first: mkfs.erofs's default for
// lz4hc is level 9, and releases between two here are as the earlier.
func libraries() []lz4.Library {
	var ls []lz4.Library
	hc := []int{10904, 11000, 11100, 10902, 10900, 10803, 10802, 10801, 10800}
	for _, r := range hc {
		ls = append(ls, lz4.Library{Release: r, Level: 9})
	}
	for _, r := range []int{10904, 11100, 10802, 10703, 129} {
		ls = append(ls, lz4.Library{Release: r})
	}
	for _, r := range hc {
		for _, l := range []int{12, 10, 11, 1, 2, 3, 4, 5, 6, 7, 8} {
			ls = append(ls, lz4.Library{Release: r, Level: l})
		}
	}
	return ls
}

// library is the one that makes most of a sample of bs.
func (img *image) library(ctx context.Context, bs []*block) (best lz4.Library, err error) {
	var some []*block
	for i := range min(samples, len(bs)) {
		b := *bs[i*len(bs)/min(samples, len(bs))]
		some = append(some, &b)
	}
	type sample struct{ packed, plain []byte }
	var mu sync.Mutex
	held := map[*block]sample{}
	if err := img.each(ctx, some, func(b *block, packed, plain []byte) {
		mu.Lock()
		held[b] = sample{packed, plain}
		mu.Unlock()
	}); err != nil {
		return best, err
	}
	most := 0
	best = libraries()[0]
	for _, l := range libraries() {
		if err := ctx.Err(); err != nil {
			return best, err
		}
		e, err := l.Encoder()
		if err != nil {
			return best, err
		}
		var same atomic.Int64
		var wg sync.WaitGroup
		for _, b := range some {
			wg.Go(func() {
				if c := *b; c.check(ctx, e, held[b].packed, held[b].plain) {
					same.Add(1)
				}
			})
		}
		wg.Wait()
		if n := int(same.Load()); n > most {
			most, best = n, l
		}
		if most == len(some) {
			break
		}
	}
	return best, ctx.Err()
}

// plains keeps the last blocks unpacked, for reads smaller than one.
type plains struct {
	mu    sync.Mutex
	kept  map[int64]*plain // by where they are
	order []int64
}

type plain struct {
	once sync.Once
	b    []byte
	err  error
}

func (ps *plains) get(img *image, e extent) ([]byte, error) {
	if ps == nil {
		_, b, err := img.unpack(e)
		return b, err
	}
	ps.mu.Lock()
	p := ps.kept[e.at]
	if p == nil {
		p = new(plain)
		if len(ps.order) >= 4*runtime.GOMAXPROCS(0) {
			delete(ps.kept, ps.order[0])
			ps.order = ps.order[1:]
		}
		ps.kept[e.at] = p
		ps.order = append(ps.order, e.at)
	}
	ps.mu.Unlock()
	p.once.Do(func() { _, p.b, p.err = img.unpack(e) })
	return p.b, p.err
}

// contents reads a file's bytes: its blocks unpacked, zeros where it has none.
type contents struct {
	img *image
	f   *file
	ps  *plains
}

func (c contents) ReadAt(p []byte, off int64) (int, error) {
	done := 0
	if off < 0 {
		return 0, errors.New("a negative offset")
	}
	if off >= c.f.size {
		return 0, io.EOF
	}
	for i := c.f.find(off); done < len(p); i++ {
		if i >= len(c.f.extents) {
			return done, io.EOF
		}
		e := c.f.extents[i]
		skip := off + int64(done) - e.off
		out := p[done:]
		out = out[:min(int64(len(out)), e.n-skip)]
		switch {
		case e.at < 0:
			clear(out)
		case e.packed == 0:
			if n, err := c.img.obj.ReadAt(out, e.at+skip); n < len(out) {
				return done + n, cmp.Or(err, io.ErrUnexpectedEOF)
			}
		default:
			b, err := c.ps.get(c.img, e)
			if err != nil {
				return done, err
			}
			if int64(len(b)) != e.n {
				return done, fmt.Errorf("two sizes of the block at %d", e.at)
			}
			copy(out, b[skip:])
		}
		done += len(out)
	}
	return done, nil
}

// Placed implements reassemble.Placed.
func (c contents) Placed() (io.ReaderAt, []reassemble.Piece) { return c.img.obj, c.f.places() }

// places is where f lies in the image, compressed or not, adjacent extents as one.
func (f *file) places() []reassemble.Piece {
	var out []reassemble.Piece
	for _, e := range f.extents {
		p := reassemble.Piece{Off: e.at, Len: e.n}
		if e.packed != 0 {
			p.Len = int64(e.packed)
		}
		if k := len(out) - 1; e.at < 0 || p.Len <= 0 {
			continue
		} else if k >= 0 && out[k].Off+out[k].Len == p.Off {
			out[k].Len += p.Len
		} else {
			out = append(out, p)
		}
	}
	return out
}

// show shows where the files lie in the image, and gives how many bytes of it they have.
func (img *image) show(ctx context.Context, size int64) (shown func(from, to int64), takes int64) {
	var at []reassemble.Piece
	for _, f := range img.files {
		for _, p := range f.places() {
			at = append(at, p)
			takes += p.Len
		}
	}
	slices.SortFunc(at, func(a, b reassemble.Piece) int { return cmp.Compare(a.Off, b.Off) })
	end := int64(0)
	at = slices.DeleteFunc(at, func(p reassemble.Piece) bool { // blocks that two files have
		if p.Off < end {
			return true
		}
		end = p.Off + p.Len
		return false
	})
	return reassemble.ShowFiles(ctx, size, at), takes
}

// reader is f's bytes: read where they lie if it is not compressed, so that the archive knows
// them for the image's (Pieces).
func (img *image) reader(f *file, ps *plains) io.ReaderAt {
	if slices.ContainsFunc(f.extents, func(e extent) bool { return e.packed != 0 }) {
		return contents{img, f, ps}
	}
	pieces := make([]reassemble.Piece, len(f.extents))
	for i, e := range f.extents {
		pieces[i] = reassemble.Piece{Off: e.at, Len: e.n}
	}
	return reassemble.NewPieces(img.obj, pieces)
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
	var all, packed []*block
	for _, f := range img.files {
		for _, e := range f.extents {
			if e.at < 0 {
				continue
			}
			b := &block{f: f, extent: e}
			if all = append(all, b); e.packed != 0 {
				packed = append(packed, b)
			}
		}
	}
	if len(all) == 0 {
		return nil, errors.New("no file with content")
	}
	if len(packed) > 0 && img.features&zeroPadding == 0 {
		return nil, errors.New("blocks at the start of their clusters")
	}
	lib := libraries()[0]
	compared := int64(0) // how much of the work that is, in bytes of the image: the files are the rest
	if len(packed) > 0 {
		compared = obj.Size() / 2
		reassemble.ReportBehind(ctx, 0, obj.Size()) // read or not, no block is compared
		if lib, err = img.library(ctx, packed); err != nil {
			return nil, err
		}
		e, err := lib.Encoder()
		if err != nil {
			return nil, err
		}
		var same, done atomic.Int64
		if err := img.each(ctx, packed, func(b *block, want, plain []byte) {
			if b.check(ctx, e, want, plain) {
				same.Add(1)
			}
			reassemble.ReportBehind(ctx, int64(float64(compared)*float64(done.Add(1))/float64(len(packed))), 0)
		}); err != nil {
			return nil, err
		}
		reassemble.ReportBehind(ctx, compared, 0) // the last two may have reported out of turn
		reassemble.LogOf(ctx).Info("erofs: blocks compressed again", "same", same.Load(), "of", len(packed), "release", lib.Release, "level", lib.Level)
	}

	// Inputs 0 and 1 are the metadata child and the runs, known last.
	inputs := make([]reassemble.InputSpec, 2, 2+len(img.files))
	var entries []reassemble.Entry
	ps := &plains{kept: map[int64]*plain{}}
	shown, takes := img.show(ctx, obj.Size())
	reassemble.ReportFiles(ctx, compared, obj.Size(), takes)
	waits := make([]func() (reassemble.InputSpec, error), len(img.files))
	for i, f := range img.files {
		waits[i] = emit.ChildAsync(io.NewSectionReader(img.reader(f, ps), 0, f.size), reassemble.Hint{Path: f.names[0].path})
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

	slices.SortStableFunc(all, func(a, b *block) int { return cmp.Compare(a.at, b.at) })
	var runs []lz4blocks.Run
	var rest []reassemble.Piece
	pos := int64(0)
	for _, b := range all {
		r := lz4blocks.Run{Off: b.at + int64(b.lead), Input: b.f.input, From: b.off, Len: b.n}
		n := b.n
		if b.extent.packed != 0 {
			r.Ahead, r.Size, r.Packed = b.ahead, b.extent.packed, b.extent.packed-b.lead
			n = int64(r.Packed)
		}
		if b.extent.packed != 0 && !b.same || r.Off < pos {
			continue
		}
		runs = append(runs, r)
		if r.Off > pos {
			rest = append(rest, reassemble.Piece{Off: pos, Len: r.Off - pos})
		}
		pos = r.Off + n
	}
	rest = append(rest, reassemble.Piece{Off: pos, Len: obj.Size() - pos})
	meta := reassemble.NewPieces(obj, rest)
	hint := reassemble.Hint{Path: obj.Hint().Path + "#" + KindMetadata, Kind: KindMetadata, Synthetic: true}
	if inputs[0], err = emit.Child(io.NewSectionReader(meta, 0, meta.Size()), hint); err != nil {
		return nil, err
	}
	entries = append(entries, reassemble.Entry{Input: 0, Path: hint.Path, Kind: hint.Kind})
	if inputs[1], err = emit.Raw(bytes.NewReader(lz4blocks.EncodeRuns(runs))); err != nil {
		return nil, err
	}
	shown(0, obj.Size())
	return &reassemble.Proposal{Op: lz4blocks.ID, Params: lib, Inputs: inputs, Entries: entries, Empty: img.empty}, nil
}
