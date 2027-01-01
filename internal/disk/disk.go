// Package disk splits images of partitioned disks, for the analyzers of each kind of partition
// table.
package disk

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

const (
	sector = 512
	window = 1 << 20
	// maxLiteral is the most bytes between partitions kept in the residue, not as a child.
	maxLiteral = 64 << 10
)

// Part is a partition of Len bytes from Off, which may be more than are in the image.
type Part struct {
	Path     string
	Off, Len int64
}

// Split proposes a splice@1 of parts, in order and none over another, each a child, and what is in
// none: a child of kind unpartitioned if it is long. An image that ends before its disk does has
// those that start before its end. The first table bytes are apart, for what follows them to
// start where it does on other disks.
func Split(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter, parts []Part, table int64, unpartitioned string) (*reassemble.Proposal, error) {
	size := obj.Size()
	var files []reassemble.Piece
	for i := range parts {
		p := &parts[i]
		if p.Off >= size {
			parts = parts[:i]
			break
		}
		p.Len = min(p.Len, size-p.Off)
		files = append(files, reassemble.Piece{Off: p.Off, Len: p.Len})
	}
	if len(parts) == 0 {
		return nil, errors.New("no partitions")
	}
	between := reassemble.ShowFiles(ctx, size, files)

	var b splice.Builder
	child := func(at, n int64, h reassemble.Hint) {
		wait := emit.ChildAsync(io.NewSectionReader(obj, at, n), h)
		b.Entry(b.Pending(wait, n), reassemble.Entry{Path: h.Path, Kind: h.Kind})
	}
	rest := func(from, to int64) error {
		start, end, err := used(ctx, obj, from, to)
		if err != nil {
			return err
		}
		b.Zeros(start - from)
		if n := end - start; n > maxLiteral {
			child(start, n, reassemble.Hint{Path: fmt.Sprintf("sector-%d.img", start/sector), Kind: unpartitioned, Synthetic: true})
		} else if n > 0 {
			p := make([]byte, n)
			if err := readFull(obj, p, start); err != nil {
				return err
			}
			b.Literal(p)
		}
		b.Zeros(to - end)
		between(from, to)
		return nil
	}
	first := make([]byte, min(table, parts[0].Off))
	if err := readFull(obj, first, 0); err != nil {
		return nil, err
	}
	b.Literal(first)
	done := int64(len(first))
	for _, p := range parts {
		if err := rest(done, p.Off); err != nil {
			return nil, err
		}
		child(p.Off, p.Len, reassemble.Hint{Path: p.Path})
		done = p.Off + p.Len
	}
	if err := rest(done, size); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}

// used is the part of [from, to) without the sectors of zeros it starts and ends with, or empty.
func used(ctx context.Context, r io.ReaderAt, from, to int64) (start, end int64, err error) {
	buf := make([]byte, min(window, to-from))
	start, end = to, to
	for at := from; at < to; at += window {
		if err := ctx.Err(); err != nil {
			return 0, 0, err
		}
		b := buf[:min(window, to-at)]
		if err := readFull(r, b, at); err != nil {
			return 0, 0, err
		}
		if len(bytes.TrimLeft(b, "\x00")) == 0 {
			continue
		}
		for i := 0; i < len(b); i += sector {
			s := b[i:min(i+sector, len(b))]
			if len(bytes.TrimLeft(s, "\x00")) == 0 {
				continue
			}
			if start == to {
				start = at + int64(i)
			}
			end = at + int64(i+len(s))
		}
	}
	return start, end, nil
}

func readFull(r io.ReaderAt, b []byte, off int64) error {
	n, err := r.ReadAt(b, off)
	if n == len(b) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}
