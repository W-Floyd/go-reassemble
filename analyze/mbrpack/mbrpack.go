// Package mbrpack decomposes update files that are a disk's partitions and the program that
// writes them, as a splice@1 of each and what is between them. The partitions are decomposed
// in turn.
//
// A file is a 6 KiB header, of unknown meaning, and the disk from its partition table on, but
// not as the table has it: 544 bytes more of the disk come after each partition, one that is
// to be left alone is not there at all, and the last may end sectors early. Then there is the
// program, which its own headers give the end of, and 32 bytes.
package mbrpack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/mbr"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "mbrpack", Version: 1}

const (
	tableAt = 6 << 10
	gap     = 544
	trailer = 32

	maxParts = 64
	// maxShort is the most sectors the last partition may lack. It is 5 in those seen.
	maxShort = 128

	sectionLen  = 40
	maxSections = 96 // that Windows loads
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "partitions analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	if len(head) < tableAt+mbr.Sector {
		return false
	}
	t, ok := mbr.Parse(head[tableAt:])
	return ok && contiguous(t) && size > tableAt+mbr.Sector+gap+trailer
}

// contiguous reports whether t's partitions come one after another from the sector after it, an
// extended one last.
func contiguous(t [4]mbr.Entry) bool {
	used := 4
	for used > 0 && t[used-1] == (mbr.Entry{}) {
		used--
	}
	next := uint64(1)
	for i, e := range t[:used] {
		if e.Count == 0 || uint64(e.Start) != next || e.Extended() && (i == 0 || i != used-1) {
			return false
		}
		next += uint64(e.Count)
	}
	return used > 0
}

// part is a partition of n bytes, at at in the file.
type part struct {
	name  string
	at, n int64
}

// layout finds the partitions, in order, and where the program is.
func layout(r io.ReaderAt, size int64) (parts []part, program int64, err error) {
	sector := make([]byte, mbr.Sector)
	read := func(at int64) error {
		if at > size-mbr.Sector {
			return fmt.Errorf("it ends before %d", at)
		}
		return readFull(r, sector, at)
	}
	if err := read(tableAt); err != nil {
		return nil, 0, err
	}
	t, ok := mbr.Parse(sector)
	if !ok || !contiguous(t) {
		return nil, 0, errors.New("no partition table")
	}
	at := int64(tableAt + mbr.Sector)
	add := func(number int, e mbr.Entry) {
		p := part{fmt.Sprintf("p%d.img", number), at, int64(e.Count) * mbr.Sector}
		parts = append(parts, p)
		at += p.n + gap
	}
	for i, e := range t {
		if e.Count == 0 {
			break
		}
		if err := read(at); err != nil {
			return nil, 0, err
		}
		l, next, logical := mbr.ParseLogical(sector)
		if !e.Extended() {
			if !logical { // or it is not there, and what follows it is
				add(i+1, e)
			}
			continue
		}
		for number := 5; ; number++ {
			if !logical || l.Start != 1 || number > maxParts {
				return nil, 0, fmt.Errorf("no table of partition %d at %d", number, at)
			}
			at += mbr.Sector
			add(number, l)
			if next.Count == 0 {
				break
			}
			if err := read(at); err != nil {
				return nil, 0, err
			}
			l, next, logical = mbr.ParseLogical(sector)
		}
	}
	if len(parts) == 0 {
		return nil, 0, errors.New("no partitions")
	}

	last := &parts[len(parts)-1]
	for range maxShort + 1 {
		if last.n <= 0 {
			break
		}
		if program = last.at + last.n + gap; program < size-trailer {
			if err := readFull(r, sector[:2], program); err != nil {
				return nil, 0, err
			}
			if string(sector[:2]) == "MZ" && programLen(r, program, size) == size-trailer-program {
				return parts, program, nil
			}
		}
		last.n -= mbr.Sector
	}
	return nil, 0, errors.New("no program after the last partition")
}

// programLen is how long the program at at is by its section headers, or -1. debug/pe would read
// a symbol table of any size into memory.
func programLen(r io.ReaderAt, at, size int64) int64 {
	le := binary.LittleEndian
	r = io.NewSectionReader(r, at, size-at)
	b := make([]byte, maxSections*sectionLen)
	if readFull(r, b[:4], 60) != nil {
		return -1
	}
	pe := int64(le.Uint32(b))
	if readFull(r, b[:24], pe) != nil || string(b[:4]) != "PE\x00\x00" {
		return -1
	}
	n, optional := int(le.Uint16(b[6:])), int64(le.Uint16(b[20:]))
	if n > maxSections || readFull(r, b[:n*sectionLen], pe+24+optional) != nil {
		return -1
	}
	end := int64(-1)
	for h := b[:n*sectionLen]; len(h) > 0; h = h[sectionLen:] {
		end = max(end, int64(le.Uint32(h[16:]))+int64(le.Uint32(h[20:])))
	}
	return end
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	parts, program, err := layout(obj, size)
	if err != nil {
		return nil, err
	}
	parts = append(parts, part{"updater.exe", program, size - trailer - program})
	files := make([]reassemble.Piece, len(parts))
	for i, p := range parts {
		files[i] = reassemble.Piece{Off: p.at, Len: p.n}
	}
	between := reassemble.ShowFiles(ctx, size, files)

	var b splice.Builder
	done := int64(0)
	rest := func(to int64) error {
		p := make([]byte, to-done) // at most the header and the table
		if err := readFull(obj, p, done); err != nil {
			return err
		}
		b.Literal(p)
		between(done, to)
		return nil
	}
	for _, p := range parts {
		if err := rest(p.at); err != nil {
			return nil, err
		}
		wait := emit.ChildAsync(io.NewSectionReader(obj, p.at, p.n), reassemble.Hint{Path: p.name})
		b.Entry(b.Pending(wait, p.n), reassemble.Entry{Path: p.name})
		done = p.at + p.n
	}
	if err := rest(size); err != nil {
		return nil, err
	}
	return b.Finish(emit)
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
