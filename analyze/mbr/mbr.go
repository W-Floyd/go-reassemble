// Package mbr decomposes images of disks partitioned by an MBR, as a splice@1 of the partitions,
// logical ones too, each decomposed in turn, and what is in none. Partitions are numbered as Linux
// does. An image that ends before its disk does has the partitions that start before its end.
package mbr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/W-Floyd/go-parttable/mbr"
	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "mbr", Version: 1}

// KindUnpartitioned marks a child that is of no partition: a boot loader, often.
const KindUnpartitioned = "mbr-unpartitioned"

const (
	window = 1 << 20
	// maxLiteral is the most bytes between partitions kept in the residue, not as a child.
	maxLiteral = 64 << 10
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "partitions analyzed at once (ChildAsync)" }

// Sniff wants a table that makes sense: a FAT volume's first sector has the same signature.
func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	t, err := mbr.Parse(head)
	return err == nil && t.Check() == nil && slices.ContainsFunc(t[:], func(e mbr.Entry) bool {
		return e.Count > 0 && int64(e.Start)*mbr.SectorSize < size
	})
}

// partitions are those that start within size bytes, in order of where, and what of each is.
func partitions(r io.ReaderAt, size int64) ([]mbr.Partition, error) {
	parts, err := mbr.Partitions(r, size)
	if err != nil {
		return nil, err
	}
	parts = slices.DeleteFunc(parts, func(p mbr.Partition) bool { return p.Off >= size })
	if len(parts) == 0 {
		return nil, errors.New("no partitions")
	}
	for i := range parts {
		parts[i].Len = min(parts[i].Len, size-parts[i].Off)
	}
	return parts, nil
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	parts, err := partitions(obj, size)
	if err != nil {
		return nil, err
	}
	files := make([]reassemble.Piece, len(parts))
	for i, p := range parts {
		files[i] = reassemble.Piece{Off: p.Off, Len: p.Len}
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
			child(start, n, reassemble.Hint{Path: fmt.Sprintf("sector-%d.img", start/mbr.SectorSize), Kind: KindUnpartitioned, Synthetic: true})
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
	// The table itself is apart, for what follows it to start where it does on other disks.
	first := make([]byte, mbr.SectorSize)
	if err := readFull(obj, first, 0); err != nil {
		return nil, err
	}
	b.Literal(first)
	done := int64(mbr.SectorSize)
	for _, p := range parts {
		if err := rest(done, p.Off); err != nil {
			return nil, err
		}
		child(p.Off, p.Len, reassemble.Hint{Path: fmt.Sprintf("p%d.img", p.Number)})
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
		for i := 0; i < len(b); i += mbr.SectorSize {
			s := b[i:min(i+mbr.SectorSize, len(b))]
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
