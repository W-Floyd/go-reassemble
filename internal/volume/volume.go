// Package volume decomposes a filesystem image whose files lie in it as they are into those
// files and the rest of it, as a blockmap@1.
package volume

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/blockmap"
)

const (
	// inlineRuns is the most runs kept in the recipe's params; more go in an input.
	inlineRuns = 64

	window = 1 << 20

	// minZeros is the shortest run of zeros left out of the metadata: a run of blocks costs 32
	// bytes, and a sector of zeros less than that once compressed.
	minZeros = 4096
)

// File is a file of an image. Pieces are where its bytes are, in its order, each from the start
// of a block and, but for the last, to the end of one. A file of none is empty.
type File struct {
	Path   string
	Pieces []reassemble.Piece
}

// Propose decomposes obj, in blocks of bs bytes, into files, none of which overlap, and one
// child of the given kind: every other block that is not zeros. A file's last block stays in
// that child if what follows the file in it is not zeros.
func Propose(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter, bs int64, kind string, files []File) (*reassemble.Proposal, error) {
	size := obj.Size()
	blocks := size / bs
	if tail := size % bs; tail != 0 {
		// blockmap@1 maps whole blocks; what is after them can only be zeros.
		if ok, err := isZeros(obj, blocks*bs, tail); err != nil {
			return nil, err
		} else if !ok {
			return nil, errors.New("the image ends in part of a block that is not zeros")
		}
	}
	inputs := []reassemble.InputSpec{{}} // the metadata, stored last
	var entries []reassemble.Entry
	var empty []reassemble.EmptyFile
	var waits []func() (reassemble.InputSpec, error)
	var runs []blockmap.Run
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(f.Pieces) == 0 {
			empty = append(empty, reassemble.EmptyFile{Path: f.Path})
			continue
		}
		in := int64(len(waits) + 1)
		var n int64
		for i, p := range f.Pieces {
			count := (p.Len + bs - 1) / bs
			part := p.Len % bs
			if p.Off < 0 || p.Len <= 0 || p.Off%bs != 0 || p.Off/bs+count > blocks || part != 0 && i < len(f.Pieces)-1 {
				return nil, fmt.Errorf("%s: %d bytes at %d are not whole blocks of the image", f.Path, p.Len, p.Off)
			}
			mapped := count
			if part != 0 {
				if ok, err := isZeros(obj, p.Off+p.Len, bs-part); err != nil {
					return nil, err
				} else if !ok {
					mapped--
				}
			}
			if mapped > 0 {
				runs = append(runs, blockmap.Run{Block: p.Off / bs, Input: in, InputBlock: n / bs, Count: mapped})
			}
			n += p.Len
		}
		entries = append(entries, reassemble.Entry{Input: int(in), Path: f.Path})
		waits = append(waits, emit.ChildAsync(io.NewSectionReader(reassemble.NewPieces(obj, f.Pieces), 0, n), reassemble.Hint{Path: f.Path}))
	}
	if len(entries) == 0 && len(empty) == 0 {
		return nil, errors.New("no regular files")
	}
	byBlock := func(a, b blockmap.Run) int { return cmp.Compare(a.Block, b.Block) }
	slices.SortFunc(runs, byBlock)
	for i := 1; i < len(runs); i++ {
		if a, b := runs[i-1], runs[i]; a.Block+a.Count > b.Block {
			return nil, fmt.Errorf("two files have the block at %d", b.Block*bs)
		}
	}
	for i, wait := range waits {
		in, err := wait()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entries[i].Path, err)
		}
		inputs = append(inputs, in)
	}

	rest, err := scanRest(ctx, obj, bs, blocks, runs)
	if err != nil {
		return nil, err
	}
	pieces := make([]reassemble.Piece, len(rest))
	for i, r := range rest {
		pieces[i] = reassemble.Piece{Off: r.Block * bs, Len: r.Count * bs}
	}
	meta := reassemble.NewPieces(obj, pieces)
	hint := reassemble.Hint{Path: obj.Hint().Path + "#" + kind, Kind: kind, Synthetic: true}
	if inputs[0], err = emit.Child(io.NewSectionReader(meta, 0, meta.Size()), hint); err != nil {
		return nil, err
	}
	entries = append(entries, reassemble.Entry{Input: 0, Path: hint.Path, Kind: kind})
	runs = append(runs, rest...)
	slices.SortFunc(runs, byBlock)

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

func readAt(r io.ReaderAt, b []byte, off int64) error {
	n, err := r.ReadAt(b, off)
	if n == len(b) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

func isZeros(r io.ReaderAt, off, n int64) (bool, error) {
	b := make([]byte, n)
	if err := readAt(r, b, off); err != nil {
		return false, err
	}
	return zeros(b), nil
}

func zeros(b []byte) bool { return len(bytes.TrimLeft(b, "\x00")) == 0 }

// scanRest is the blocks no file has that are not zeros, as runs of input 0, which holds them
// end to end.
func scanRest(ctx context.Context, obj io.ReaderAt, bs, blocks int64, files []blockmap.Run) ([]blockmap.Run, error) {
	per := max(window/bs, 1)
	buf := make([]byte, per*bs)
	var runs []blockmap.Run
	var out int64
	gap := func(from, to int64) error {
		for at := from; at < to; at += per {
			if err := ctx.Err(); err != nil {
				return err
			}
			b := buf[:min(per, to-at)*bs]
			if err := readAt(obj, b, at*bs); err != nil {
				return err
			}
			for i := int64(0); i < int64(len(b))/bs; i++ {
				if zeros(b[i*bs:][:bs]) {
					continue
				}
				if k := len(runs) - 1; k >= 0 {
					end := runs[k].Block + runs[k].Count
					if skipped := at + i - end; end >= from && (skipped == 0 || skipped*bs < minZeros) {
						runs[k].Count += skipped + 1
						out += skipped + 1
						continue
					}
				}
				runs = append(runs, blockmap.Run{Block: at + i, InputBlock: out, Count: 1})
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
		pos = f.Block + f.Count
	}
	return runs, gap(pos, blocks)
}
