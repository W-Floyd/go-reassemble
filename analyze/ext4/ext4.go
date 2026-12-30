// Package ext4 decomposes ext4 images (go-ext4 reads only those with extents, not ext2/3)
// into their regular files, as a
// blockmap@1 of the files' blocks and the rest of the image: every non-zero block no file
// claims (superblocks, inode tables, directories, the journal) goes into one metadata
// child, so the recipe rebuilds the image exactly with no delta. A file held in its inode
// (inline_data) is listed too, its bytes staying in that child.
package ext4

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"

	goext4 "github.com/W-Floyd/go-ext4"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/verity"
	"github.com/W-Floyd/go-reassemble/ops/blockmap"
)

var ID = reassemble.OpID{Name: "ext4", Version: 5} // 3 lists empty files, and hard links' modes; 4 reads meta_bg; 5 takes verity data off

// KindMetadata marks the child holding an image's non-file blocks, so that rescan and
// delta search treat it apart from the files.
const KindMetadata = "ext4-metadata"

// inlineRuns is the most runs kept in the recipe's params; more go in an input.
const inlineRuns = 64

const (
	sbOffset  = 1024
	logBSAt   = sbOffset + 0x18
	magicAt   = sbOffset + 0x38
	revAt     = sbOffset + 0x4C
	ext4Magic = 0xEF53
	maxLogBS  = 6 // 64 KiB blocks
	maxRev    = 1
	inodeRoot = 2
	sModeMask = 0o7777
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "files analyzed at once (ChildAsync)" }

// Relists: version 2 left out empty files and hard links' modes. 3's and 4's recipes lack nothing, but
// one not relisted would be analyzed again in full, as one of an image with verity data must be.
func (Analyzer) Relists() (from, to int) { return 2, 5 }

func (Analyzer) Structure(kind string) bool { return kind == KindMetadata }

// Sniff declines an image's own metadata child: it holds the superblock, not the blocks it
// describes. The magic alone matches one object in 65,536 by chance. The block count is not
// held to size: a truncated image may still decompose.
func (Analyzer) Sniff(head []byte, size int64, hint reassemble.Hint) bool {
	le := binary.LittleEndian
	return hint.Kind != KindMetadata && len(head) >= revAt+4 && size >= 2*sbOffset &&
		le.Uint16(head[magicAt:]) == ext4Magic && le.Uint32(head[revAt:]) <= maxRev && le.Uint32(head[logBSAt:]) <= maxLogBS
}

// fileRun maps Count blocks of the image, from Block, to input Input from InputBlock.
type fileRun = blockmap.Run

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (p *reassemble.Proposal, err error) {
	// go-ext4 reports malformed images by panicking, and images are untrusted.
	defer func() {
		if r := recover(); r != nil {
			p, err = nil, fmt.Errorf("ext4: %v", r)
		}
	}()
	if p, err := verity.Propose(ctx, obj, emit); p != nil || err != nil {
		return p, err
	}
	size := obj.Size()
	rs := io.NewSectionReader(obj, 0, size)
	if _, err := rs.Seek(goext4.Superblock0Offset, io.SeekStart); err != nil {
		return nil, err
	}
	sb, err := goext4.NewSuperblockWithReader(rs)
	if err != nil {
		return nil, err
	}
	bs := int64(sb.BlockSize())
	nBlocks := size / bs
	if tail := size % bs; tail != 0 {
		// blockmap@1 maps whole blocks; a partial last block can only be zeros.
		if nz, err := nonZero(obj, nBlocks*bs, tail); err != nil || nz {
			return nil, errors.Join(err, errors.New("ext4: image ends in a non-zero partial block"))
		}
	}
	bgdl, err := goext4.NewBlockGroupDescriptorListWithReadSeeker(rs, sb)
	if err != nil {
		return nil, err
	}
	openInode := func(n int) (*goext4.Inode, error) {
		bgd, err := bgdl.GetWithAbsoluteInode(n)
		if err != nil {
			return nil, err
		}
		return goext4.NewInodeWithReadSeeker(bgd, rs, n)
	}
	root, err := openInode(inodeRoot)
	if err != nil {
		return nil, err
	}
	dw, err := goext4.NewDirectoryWalk(rs, root.BlockGroupDescriptor(), inodeRoot)
	if err != nil {
		return nil, err
	}

	// Input 0 is the metadata child, emitted last, once the files' blocks are known.
	inputs := []reassemble.InputSpec{{}}
	var entries []reassemble.Entry
	var empty []reassemble.EmptyFile
	var runs []fileRun
	var waits []pendingFile                  // files being stored, alongside the walk
	byInode := map[uint32]reassemble.Entry{} // hard links share an input
	add := func(ino uint32, name, mode string, r *io.SectionReader) int64 {
		i := int64(len(inputs))
		inputs = append(inputs, reassemble.InputSpec{})
		waits = append(waits, pendingFile{i, name, emit.ChildAsync(r, reassemble.Hint{Path: name})})
		byInode[ino] = reassemble.Entry{Input: int(i), Path: name, Mode: mode}
		entries = append(entries, byInode[ino])
		return i
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name, de, err := dw.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if !de.IsRegular() {
			continue
		}
		ino := de.Data().Inode
		if e, ok := byInode[ino]; ok {
			e.Path = name
			entries = append(entries, e)
			continue
		}
		inode, err := openInode(int(ino))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		fsize := int64(inode.Size())
		mode := strconv.FormatInt(int64(inode.Data().IMode&sModeMask), 8)
		if fsize == 0 {
			empty = append(empty, reassemble.EmptyFile{Path: name, Mode: mode})
			continue
		}
		if inode.Flag(goext4.InodeFlagInlineData) {
			// Its bytes are in its inode, so in the metadata: an input that no run maps, for
			// the listing.
			data, err := inode.InlineData()
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			add(ino, name, mode, io.NewSectionReader(bytes.NewReader(data), 0, fsize))
			continue
		}
		frs, err := goext4.NewExtentNavigatorWithReadSeeker(rs, inode).BlockRuns()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		fileBlocks := (fsize + bs - 1) / bs
		for _, r := range frs {
			if int64(r.Physical+r.Count) > nBlocks || int64(r.Logical+r.Count) > fileBlocks {
				return nil, fmt.Errorf("%s: blocks %d+%d lie outside the image", name, r.Physical, r.Count)
			}
		}
		// Its own copy of the runs: the slack check below trims frs, and an object read in place
		// is read again when the image's recipe is verified.
		fa := reassemble.NewPieces(obj, filePieces(frs, bs, fsize))
		i := add(ino, name, mode, io.NewSectionReader(fa, 0, fsize))

		if len(frs) == 0 {
			continue // all holes
		}
		// blockmap@1 zero-pads a file's last block; slack that is not zero stays metadata.
		last := frs[len(frs)-1]
		if int64(last.Logical+last.Count) == fileBlocks && fsize%bs != 0 {
			off := int64(last.Physical+last.Count-1)*bs + fsize%bs
			if nz, err := nonZero(obj, off, bs-fsize%bs); err != nil {
				return nil, err
			} else if nz {
				frs[len(frs)-1].Count--
			}
		}
		for _, r := range frs {
			if r.Count > 0 {
				runs = append(runs, fileRun{Block: int64(r.Physical), Input: i, InputBlock: int64(r.Logical), Count: int64(r.Count)})
			}
		}
	}
	if len(entries) == 0 && len(empty) == 0 {
		return nil, errors.New("ext4: no regular files")
	}

	for _, w := range waits {
		in, err := w.wait()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", w.name, err)
		}
		inputs[w.input] = in
	}
	runs = claim(runs)
	metaRuns, err := scanMeta(ctx, obj, bs, nBlocks, runs)
	if err != nil {
		return nil, err
	}
	var mp []reassemble.Piece
	for _, r := range metaRuns {
		mp = append(mp, reassemble.Piece{Off: r.Block * bs, Len: r.Count * bs})
	}
	meta := reassemble.NewPieces(obj, mp)
	hint := reassemble.Hint{Path: obj.Hint().Path + "#ext4-metadata", Kind: KindMetadata, Synthetic: true}
	if inputs[0], err = emit.Child(io.NewSectionReader(meta, 0, meta.Size()), hint); err != nil {
		return nil, err
	}
	entries = append(entries, reassemble.Entry{Input: 0, Path: hint.Path, Kind: hint.Kind})
	runs = merge(runs, metaRuns)

	params := blockmap.Params{BlockSize: bs}
	if len(runs) <= inlineRuns {
		params.Runs = runs
	} else {
		in, err := emit.Raw(bytes.NewReader(blockmap.EncodeRuns(runs)))
		if err != nil {
			return nil, err
		}
		i := int64(len(inputs))
		inputs = append(inputs, in)
		params.RunsInput = &i
	}
	return &reassemble.Proposal{Op: blockmap.ID, Params: params, Inputs: inputs, Entries: entries, Empty: empty}, nil
}

// claim sorts runs by image block and trims any overlap: a block claimed twice (shared
// blocks, or a corrupt image) belongs to the first claim.
func claim(runs []fileRun) []fileRun {
	slices.SortStableFunc(runs, func(a, b fileRun) int { return cmp.Compare(a.Block, b.Block) })
	out := runs[:0]
	var next int64
	for _, r := range runs {
		if skip := next - r.Block; skip > 0 {
			if skip >= r.Count {
				continue
			}
			r.Block, r.InputBlock, r.Count = r.Block+skip, r.InputBlock+skip, r.Count-skip
		}
		out = append(out, r)
		next = r.Block + r.Count
	}
	return out
}

func merge(a, b []fileRun) []fileRun {
	out := append(slices.Clone(a), b...)
	slices.SortFunc(out, func(x, y fileRun) int { return cmp.Compare(x.Block, y.Block) })
	return out
}

func nonZero(r io.ReaderAt, off, n int64) (bool, error) {
	b := make([]byte, n)
	if _, err := r.ReadAt(b, off); err != nil && err != io.EOF {
		return false, err
	}
	return !isZero(b), nil
}

func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// pendingFile is a file ChildAsync is storing, for the input it fills.
type pendingFile struct {
	input int64
	name  string
	wait  func() (reassemble.InputSpec, error)
}

// filePieces are where a file's bytes lie in the image: its block runs, holes as zeros.
// Read in place through them, ingest hashes a file and copies it only when it is new: across
// releases of an image, most files already are stored.
func filePieces(runs []goext4.BlockRun, bs, size int64) []reassemble.Piece {
	var out []reassemble.Piece
	var pos int64 // file offset
	for _, r := range runs {
		start := min(int64(r.Logical)*bs, size)
		if start > pos {
			out = append(out, reassemble.Piece{Off: -1, Len: start - pos})
		}
		n := min(int64(r.Count)*bs, size-start)
		if n > 0 {
			out = append(out, reassemble.Piece{Off: int64(r.Physical) * bs, Len: n})
		}
		pos = start + n
	}
	if pos < size {
		out = append(out, reassemble.Piece{Off: -1, Len: size - pos})
	}
	return out
}

// scanMeta finds the image's metadata: every non-zero block no file claims, as runs of input
// 0 in image order.
func scanMeta(ctx context.Context, obj io.ReaderAt, bs, nBlocks int64, files []fileRun) ([]fileRun, error) {
	const chunk = 256 // blocks read at once
	var runs []fileRun
	var out int64 // metadata blocks so far
	buf := make([]byte, chunk*bs)
	gap := func(from, to int64) error {
		for b := from; b < to; b += chunk {
			if err := ctx.Err(); err != nil {
				return err
			}
			n := min(chunk, to-b)
			if k, err := obj.ReadAt(buf[:n*bs], b*bs); int64(k) < n*bs {
				if err == nil || err == io.EOF {
					err = io.ErrUnexpectedEOF
				}
				return err
			}
			for i := int64(0); i < n; i++ {
				if isZero(buf[i*bs : (i+1)*bs]) {
					continue
				}
				if k := len(runs) - 1; k >= 0 && runs[k].Block+runs[k].Count == b+i {
					runs[k].Count++
				} else {
					runs = append(runs, fileRun{Block: b + i, Input: 0, InputBlock: out, Count: 1})
				}
				out++
			}
		}
		return nil
	}
	var pos int64
	for _, f := range files {
		if err := gap(pos, f.Block); err != nil {
			return nil, err
		}
		pos = max(pos, f.Block+f.Count)
	}
	return runs, gap(pos, nBlocks)
}
