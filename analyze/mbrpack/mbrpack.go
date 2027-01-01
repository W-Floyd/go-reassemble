// Package mbrpack decomposes update files that are a disk's partitions and the program that
// writes them, as a splice@1 of the header, the disk, the program and what is between them.
// The disk is put back as its table has it, for analyze/mbr to decompose as any other, and the
// header is decrypted by analyze/aerith, if it has the passwords.
//
// A file is a 6 KiB encrypted header, and the disk from its partition table on, but not as the
// table has it: 544 bytes more come after each partition, one that is to be left alone is not
// there at all, and the last may end sectors early. Zeros stand for what is not there. Then
// there is the program, which its own headers give the end of, and 32 bytes.
package mbrpack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/W-Floyd/go-parttable/mbr"
	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "mbrpack", Version: 2} // 2: the header and the disk are objects

// The names of what a file holds, which gives none.
const (
	Header  = "header.bin"
	Disk    = "disk.img"
	Program = "updater.exe"

	KindHeader = "mbrpack-header"
)

const (
	tableAt = 6 << 10
	gap     = 544
	trailer = 32

	maxParts = 64
	// maxShort is the most sectors the last partition may lack. It is 5 in those seen.
	maxShort = 128
	// maxGrowth is how many times the file's size the disk may be: what is not there can be 2 TiB.
	maxGrowth = 8

	sectionLen  = 40
	maxSections = 96 // that Windows loads
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "the disk and the program analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	if len(head) < tableAt+mbr.SectorSize {
		return false
	}
	t, err := mbr.Parse(head[tableAt:])
	return err == nil && contiguous(t) && size > tableAt+mbr.SectorSize+gap+trailer
}

// contiguous reports whether t's partitions come one after another from the sector after it, an
// extended one last.
func contiguous(t mbr.Table) bool {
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

// part is n bytes of the disk, from disk on, at at in the file.
type part struct {
	at, disk, n int64
}

// layout finds the disk's parts, in order, its size, and where the program is.
func layout(r io.ReaderAt, size int64) (parts []part, disk, program int64, err error) {
	sector := make([]byte, mbr.SectorSize)
	read := func(at int64) error {
		if at > size-mbr.SectorSize {
			return fmt.Errorf("it ends before %d", at)
		}
		return readFull(r, sector, at)
	}
	fail := func(err error) ([]part, int64, int64, error) { return nil, 0, 0, err }
	if err := read(tableAt); err != nil {
		return fail(err)
	}
	t, err := mbr.Parse(sector)
	if err != nil || !contiguous(t) {
		return fail(errors.New("no partition table"))
	}
	at := int64(tableAt)
	table := func() {
		parts = append(parts, part{at, disk, mbr.SectorSize})
		at += mbr.SectorSize
		disk += mbr.SectorSize
	}
	partition := func(e mbr.Entry) {
		n := int64(e.Count) * mbr.SectorSize
		parts = append(parts, part{at, disk, n})
		at += n + gap
		disk += n
	}
	table()
	found := false
	for _, e := range t {
		if e.Count == 0 {
			break
		}
		if err := read(at); err != nil {
			return fail(err)
		}
		l, next, notLogical := mbr.ParseLogical(sector)
		if !e.Extended() {
			if notLogical == nil { // it is not there, and this is what follows it
				disk += int64(e.Count) * mbr.SectorSize
			} else {
				partition(e)
				found = true
			}
			continue
		}
		for number := 5; ; number++ {
			if notLogical != nil || l.Start != 1 || number > maxParts {
				return fail(fmt.Errorf("no table of partition %d at %d", number, at))
			}
			table()
			partition(l)
			found = true
			if next.Count == 0 {
				break
			}
			if (int64(e.Start)+int64(next.Start))*mbr.SectorSize != disk {
				return fail(fmt.Errorf("partition %d is apart from the one before", number+1))
			}
			if err := read(at); err != nil {
				return fail(err)
			}
			l, next, notLogical = mbr.ParseLogical(sector)
		}
	}
	if !found {
		return fail(errors.New("no partitions"))
	}
	if disk/maxGrowth > size {
		return fail(fmt.Errorf("a disk of %d bytes", disk))
	}

	last := &parts[len(parts)-1]
	for range maxShort + 1 {
		if last.n <= 0 {
			break
		}
		if program = last.at + last.n + gap; program < size-trailer {
			if err := readFull(r, sector[:2], program); err != nil {
				return fail(err)
			}
			if string(sector[:2]) == "MZ" && programLen(r, program, size) == size-trailer-program {
				return parts, disk, program, nil
			}
		}
		last.n -= mbr.SectorSize
	}
	return fail(errors.New("no program after the last partition"))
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
	parts, diskSize, program, err := layout(obj, size)
	if err != nil {
		return nil, err
	}
	var files, pieces []reassemble.Piece // in the file, and of the disk
	end := int64(0)
	for _, p := range parts {
		pc := reassemble.Piece{Off: p.at, Len: p.n}
		files = append(files, pc)
		if p.disk > end {
			pieces = append(pieces, reassemble.Piece{Off: -1, Len: p.disk - end})
		}
		pieces = append(pieces, pc)
		end = p.disk + p.n
	}
	if diskSize > end {
		pieces = append(pieces, reassemble.Piece{Off: -1, Len: diskSize - end})
	}
	programLen := size - trailer - program
	between := reassemble.ShowFiles(ctx, size, append(files, reassemble.Piece{Off: program, Len: programLen}))

	child := func(r io.ReaderAt, n int64, h reassemble.Hint) func() (reassemble.InputSpec, error) {
		return emit.ChildAsync(io.NewSectionReader(r, 0, n), h)
	}
	waitHeader := child(obj, tableAt, reassemble.Hint{Path: Header, Kind: KindHeader, Synthetic: true})
	waitDisk := child(reassemble.NewPieces(obj, pieces), diskSize, reassemble.Hint{Path: Disk, Synthetic: true})
	waitProgram := emit.ChildAsync(io.NewSectionReader(obj, program, programLen), reassemble.Hint{Path: Program})

	var b splice.Builder
	b.Entry(b.Pending(waitHeader, tableAt), reassemble.Entry{Path: Header, Kind: KindHeader})
	between(0, tableAt)
	done := int64(tableAt)
	rest := func(to int64) error {
		p := make([]byte, to-done) // at most a gap
		if err := readFull(obj, p, done); err != nil {
			return err
		}
		b.Literal(p)
		between(done, to)
		return nil
	}
	disk, err := waitDisk()
	if err != nil {
		return nil, err
	}
	b.Entry(b.Input(disk, 0, 0), reassemble.Entry{Path: Disk})
	for _, p := range parts {
		if err := rest(p.at); err != nil {
			return nil, err
		}
		b.Input(disk, p.disk, p.n)
		done = p.at + p.n
	}
	if err := rest(program); err != nil {
		return nil, err
	}
	b.Entry(b.Pending(waitProgram, programLen), reassemble.Entry{Path: Program})
	done = program + programLen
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
