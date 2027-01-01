// Package ext4 decomposes ext2, ext3 and ext4 images into their regular files, as a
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

var ID = reassemble.OpID{Name: "ext4", Version: 6} // 3 lists empty files, and hard links' modes; 4 reads meta_bg; 5 takes verity data off; 6 reads ext2/3 and lost+found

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
	sModeMask = 0o7777
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "files analyzed at once (ChildAsync)" }

// Relists: version 2 left out empty files and hard links' modes. 3's to 5's recipes lack nothing, but
// one not relisted would be analyzed again in full, as one of an image with verity data, or with files
// in lost+found, must be.
func (Analyzer) Relists() (from, to int) { return 2, 6 }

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

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	if p, err := verity.Propose(ctx, obj, emit); p != nil || err != nil {
		return p, err
	}
	size := obj.Size()
	fs, err := goext4.Open(obj, size)
	if err != nil {
		return nil, err
	}
	bs := fs.BlockSize()
	nBlocks := size / bs
	if tail := size % bs; tail != 0 {
		// blockmap@1 maps whole blocks; a partial last block can only be zeros.
		if nz, err := nonZero(obj, nBlocks*bs, tail); err != nil || nz {
			return nil, errors.Join(err, errors.New("ext4: image ends in a non-zero partial block"))
		}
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
	err = fs.Walk(func(f *goext4.File) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !f.FileMode().IsRegular() {
			return nil
		}
		if e, ok := byInode[f.Inode]; ok {
			e.Path = f.Path
			entries = append(entries, e)
			return nil
		}
		mode := strconv.FormatInt(int64(f.Mode&sModeMask), 8)
		if f.Size == 0 {
			empty = append(empty, reassemble.EmptyFile{Path: f.Path, Mode: mode})
			return nil
		}
		extents, err := f.Extents()
		if err != nil {
			return fmt.Errorf("%s: %w", f.Path, err)
		}
		// Read in place, ingest hashes a file and copies it only when it is new: across
		// releases of an image, most files already are stored.
		pieces := make([]reassemble.Piece, len(extents))
		for i, e := range extents {
			pieces[i] = reassemble.Piece(e)
		}
		i := add(f.Inode, f.Path, mode, io.NewSectionReader(reassemble.NewPieces(obj, pieces), 0, f.Size))
		if f.Inline {
			return nil // its bytes stay in the metadata: an input that no run maps, for the listing
		}
		var pos int64 // file offset
		for _, e := range extents {
			at := pos
			pos += e.Len
			if e.Off < 0 {
				continue
			}
			r := fileRun{Block: e.Off / bs, Input: i, InputBlock: at / bs, Count: (e.Len + bs - 1) / bs}
			if r.Block+r.Count > nBlocks {
				return fmt.Errorf("%s: blocks %d+%d lie outside the image", f.Path, r.Block, r.Count)
			}
			// blockmap@1 zero-pads a file's last block; slack that is not zero stays metadata.
			if part := e.Len % bs; part != 0 {
				if nz, err := nonZero(obj, e.Off+e.Len, bs-part); err != nil {
					return err
				} else if nz {
					r.Count--
				}
			}
			if r.Count > 0 {
				runs = append(runs, r)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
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
