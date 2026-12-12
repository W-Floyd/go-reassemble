// Package ext4 decomposes ext4 images (go-ext4 reads only those with extents, not ext2/3)
// into their regular files, as a
// blockmap@1 of the files' blocks and the rest of the image: every non-zero block no file
// claims (superblocks, inode tables, directories, the journal) goes into one metadata
// child, so the recipe rebuilds the image exactly with no delta.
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
	"github.com/W-Floyd/go-reassemble/ops/blockmap"
)

var ID = reassemble.OpID{Name: "ext4", Version: 1}

// KindMetadata marks the child holding an image's non-file blocks, so that rescan and
// delta search treat it apart from the files.
const KindMetadata = "ext4-metadata"

// inlineRuns is the most runs kept in the recipe's params; more go in an input.
const inlineRuns = 64

const (
	sbOffset  = 1024
	magicAt   = sbOffset + 0x38
	ext4Magic = 0xEF53
	inodeRoot = 2
	sModeMask = 0o7777
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return len(head) >= magicAt+2 && size >= 2*sbOffset && binary.LittleEndian.Uint16(head[magicAt:]) == ext4Magic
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
	var runs []fileRun
	var waits []pendingFile       // files being stored, alongside the walk
	byInode := map[uint32]int64{} // hard links share an input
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
		if i, ok := byInode[ino]; ok {
			entries = append(entries, reassemble.Entry{Input: int(i), Path: name})
			continue
		}
		inode, err := openInode(int(ino))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		fsize := int64(inode.Size())
		if fsize == 0 || inode.Flag(goext4.InodeFlagInlineData) {
			continue // no blocks of its own: its bytes are metadata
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
		fa := &fileAt{obj: obj, runs: slices.Clone(frs), bs: bs, size: fsize}
		i := int64(len(inputs))
		inputs = append(inputs, reassemble.InputSpec{})
		waits = append(waits, pendingFile{i, name, emit.ChildAsync(io.NewSectionReader(fa, 0, fsize), reassemble.Hint{Path: name})})
		byInode[ino] = i
		entries = append(entries, reassemble.Entry{Input: int(i), Path: name, Mode: strconv.FormatInt(int64(inode.Data().IMode&sModeMask), 8)})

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
	if len(entries) == 0 {
		return nil, errors.New("ext4: no regular files with blocks")
	}

	for _, w := range waits {
		in, err := w.wait()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", w.name, err)
		}
		inputs[w.input] = in
	}
	runs = claim(runs)
	meta := &metaReader{obj: obj, bs: bs, nBlocks: nBlocks, files: runs}
	hint := reassemble.Hint{Path: obj.Hint().Path + "#ext4-metadata", Kind: KindMetadata}
	if inputs[0], err = emit.Child(meta, hint); err != nil {
		return nil, err
	}
	entries = append(entries, reassemble.Entry{Input: 0, Path: hint.Path, Kind: hint.Kind})
	runs = merge(runs, meta.runs)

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
	return &reassemble.Proposal{Op: blockmap.ID, Params: params, Inputs: inputs, Entries: entries}, nil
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

// fileAt reads a file's bytes from the image through its block runs, holes as zeros. Read at
// offsets, ingest hashes the file in place and copies it only when it is new: across releases
// of an image, most files already are stored.
type fileAt struct {
	obj  io.ReaderAt
	runs []goext4.BlockRun // ascending by Logical
	bs   int64
	size int64
}

func (f *fileAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("ext4: negative offset")
	}
	if off >= f.size {
		return 0, io.EOF
	}
	want := min(int64(len(p)), f.size-off)
	var n int64
	for n < want {
		pos := off + n
		lb := pos / f.bs
		i, _ := slices.BinarySearchFunc(f.runs, lb, func(r goext4.BlockRun, b int64) int {
			return cmp.Compare(int64(r.Logical+r.Count)-1, b)
		})
		chunk := p[n:want]
		if i == len(f.runs) || int64(f.runs[i].Logical) > lb { // a hole, up to the next run
			end := f.size
			if i < len(f.runs) {
				end = min(end, int64(f.runs[i].Logical)*f.bs)
			}
			chunk = chunk[:min(int64(len(chunk)), end-pos)]
			clear(chunk)
			n += int64(len(chunk))
			continue
		}
		r := f.runs[i]
		chunk = chunk[:min(int64(len(chunk)), min(f.size, int64(r.Logical+r.Count)*f.bs)-pos)]
		k, err := f.obj.ReadAt(chunk, int64(r.Physical)*f.bs+pos-int64(r.Logical)*f.bs)
		n += int64(k)
		if k < len(chunk) {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return int(n), err
		}
	}
	if want < int64(len(p)) {
		return int(n), io.EOF
	}
	return int(n), nil
}

// metaReader yields every non-zero block that no file claims, in image order, and records
// where each came from as runs of input 0.
type metaReader struct {
	obj     io.ReaderAt
	bs      int64
	nBlocks int64
	files   []fileRun // sorted, not overlapping
	block   int64     // next image block to consider
	out     int64     // blocks yielded so far
	runs    []fileRun
	buf     []byte
}

func (m *metaReader) Read(p []byte) (int, error) {
	if len(m.buf) > 0 {
		n := copy(p, m.buf)
		m.buf = m.buf[n:]
		return n, nil
	}
	blk := make([]byte, m.bs)
	for m.block < m.nBlocks {
		for len(m.files) > 0 && m.files[0].Block+m.files[0].Count <= m.block {
			m.files = m.files[1:]
		}
		if len(m.files) > 0 && m.files[0].Block <= m.block {
			m.block = m.files[0].Block + m.files[0].Count
			continue
		}
		b := m.block
		m.block++
		if _, err := m.obj.ReadAt(blk, b*m.bs); err != nil && err != io.EOF {
			return 0, err
		}
		if isZero(blk) {
			continue
		}
		if n := len(m.runs); n > 0 && m.runs[n-1].Block+m.runs[n-1].Count == b {
			m.runs[n-1].Count++
		} else {
			m.runs = append(m.runs, fileRun{Block: b, Input: 0, InputBlock: m.out, Count: 1})
		}
		m.out++
		n := copy(p, blk)
		m.buf = blk[n:]
		return n, nil
	}
	return 0, io.EOF
}
