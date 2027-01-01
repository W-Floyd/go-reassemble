// Package mbr decomposes images of disks partitioned by an MBR, as a splice@1 of the partitions,
// logical ones too, each decomposed in turn, and what is in none. Partitions are numbered as Linux
// does. An image that ends before its disk does has the partitions that start before its end.
package mbr

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/mbr"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "mbr", Version: 1}

// KindUnpartitioned marks a child that is of no partition: a boot loader, often.
const KindUnpartitioned = "mbr-unpartitioned"

const (
	// protective is the type of the one partition a GPT disk's MBR has, which is no partition.
	protective = 0xee
	maxLogical = 256

	window = 1 << 20
	// maxLiteral is the most bytes between partitions kept in the residue, not as a child.
	maxLiteral = 64 << 10
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "partitions analyzed at once (ChildAsync)" }

// Sniff wants a table that makes sense: a FAT volume's first sector has the same signature.
func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	t, ok := mbr.Parse(head)
	if !ok {
		return false
	}
	within, typed := false, false
	for i, e := range t {
		if e == (mbr.Entry{}) {
			continue
		}
		if e.Type == protective || e.Start == 0 || e.Count == 0 {
			return false
		}
		for _, o := range t[:i] {
			if uint64(e.Start) < uint64(o.Start)+uint64(o.Count) && uint64(o.Start) < uint64(e.Start)+uint64(e.Count) {
				return false
			}
		}
		typed = typed || e.Type != 0 // one of none is a partition to Linux
		within = within || int64(e.Start)*mbr.Sector < size
	}
	return within && typed
}

// part is a partition, or what of it is in the image: n bytes at at.
type part struct {
	number int
	at, n  int64
}

// partitions are those that start within size bytes, in order of where.
func partitions(r io.ReaderAt, size int64) ([]part, error) {
	sector := make([]byte, mbr.Sector)
	if err := readFull(r, sector, 0); err != nil {
		return nil, err
	}
	t, ok := mbr.Parse(sector)
	if !ok {
		return nil, errors.New("no partition table")
	}
	var parts []part
	add := func(number int, start int64, e mbr.Entry) {
		if at := start * mbr.Sector; at < size {
			parts = append(parts, part{number, at, min(int64(e.Count)*mbr.Sector, size-at)})
		}
	}
	number := 5
	for i, e := range t {
		if e.Count == 0 {
			continue
		}
		if !e.Extended() {
			add(i+1, int64(e.Start), e)
			continue
		}
		// Each table has one logical partition, from the table on, and where the next table is,
		// from the first. One that cannot be read ends them, as it does for Linux.
		base := int64(e.Start)
		seen := map[int64]bool{}
		for at, more := base, true; more && !seen[at] && len(seen) < maxLogical && (at+1)*mbr.Sector <= size; {
			seen[at] = true
			if err := readFull(r, sector, at*mbr.Sector); err != nil {
				return nil, err
			}
			l, ok := mbr.Parse(sector)
			if !ok {
				break
			}
			table := at
			more = false
			for _, e := range l {
				switch {
				case e.Count == 0:
				case !e.Extended():
					add(number, table+int64(e.Start), e)
					number++
				case !more:
					at, more = base+int64(e.Start), true
				}
			}
		}
	}
	if len(parts) == 0 {
		return nil, errors.New("no partitions")
	}
	slices.SortFunc(parts, func(a, b part) int { return cmp.Compare(a.at, b.at) })
	end := int64(mbr.Sector)
	for _, p := range parts {
		if p.at < end {
			return nil, fmt.Errorf("partition %d is over another, or a table", p.number)
		}
		end = p.at + p.n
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
		files[i] = reassemble.Piece{Off: p.at, Len: p.n}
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
			child(start, n, reassemble.Hint{Path: fmt.Sprintf("sector-%d.img", start/mbr.Sector), Kind: KindUnpartitioned, Synthetic: true})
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
	first := make([]byte, mbr.Sector)
	if err := readFull(obj, first, 0); err != nil {
		return nil, err
	}
	b.Literal(first)
	done := int64(mbr.Sector)
	for _, p := range parts {
		if err := rest(done, p.at); err != nil {
			return nil, err
		}
		child(p.at, p.n, reassemble.Hint{Path: fmt.Sprintf("p%d.img", p.number)})
		done = p.at + p.n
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
		for i := 0; i < len(b); i += mbr.Sector {
			s := b[i:min(i+mbr.Sector, len(b))]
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
