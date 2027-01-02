// Package cerom decomposes Windows CE ROM images (.nb0), found at the sectors of an image of a boot
// partition or a flash too, into their files and their modules' sections, as a splice@1 of them.
package cerom

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/celzx"
	"github.com/W-Floyd/go-reassemble/internal/disk"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var (
	ID     = reassemble.OpID{Name: "cerom", Version: 1}
	ScanID = reassemble.OpID{Name: "cerom-scan", Version: 1}
)

const (
	magicAt    = 0x40 // "ECEC", the address of the header, its offset in the image
	headerLen  = 84
	moduleLen  = 32
	fileLen    = 28
	sectionLen = 24
	maxEntries = 1 << 14
	compressed = 0x2000 // a section's flag
	align      = 512
	maxROM     = 256 << 20 // read whole
	minScan    = 1 << 20

	// What starts as random bytes is not scanned, as cpioscan judges it.
	headLen = 64 << 10
	skipped = 4 << 10
	maxChi  = 400
)

var errROM = errors.New("not a CE ROM")

type header struct {
	first, size    uint32 // the address it is for, and how long it is
	toc            uint32
	modules, files uint32
}

// parse reads the header of a ROM at the start of r, of up to size bytes.
func parse(r io.ReaderAt, size int64) (h header, err error) {
	le := binary.LittleEndian
	b := make([]byte, headerLen)
	if _, err := r.ReadAt(b[:12], magicAt); err != nil || string(b[:4]) != "ECEC" {
		return h, errROM
	}
	at, off := le.Uint32(b[4:]), le.Uint32(b[8:])
	if off%4 != 0 || int64(off)+headerLen > size {
		return h, errROM
	}
	if _, err := r.ReadAt(b, int64(off)); err != nil {
		return h, errROM
	}
	first, last := le.Uint32(b[8:]), le.Uint32(b[12:])
	h = header{first: first, size: last - first, toc: off + headerLen, modules: le.Uint32(b[16:]), files: le.Uint32(b[48:])}
	if last <= first || at-first != off || int64(h.size) > min(size, maxROM) || h.modules > maxEntries || h.files > maxEntries ||
		int64(h.toc)+int64(h.modules)*moduleLen+int64(h.files)*fileLen > int64(h.size) {
		return h, errROM
	}
	return h, nil
}

// Scan splits an image that has ROMs in it, at sectors, into them and the rest.
type Scan struct{}

func (Scan) ID() reassemble.OpID { return ScanID }

func (Scan) Parallel() string { return "ROMs analyzed at once (ChildAsync)" }

// SniffsHintOnly: a ROM may be anywhere.
func (Scan) SniffsHintOnly() {}

// Sniff leaves out what a container knows the format of.
func (Scan) Sniff(_ []byte, size int64, h reassemble.Hint) bool {
	return size >= minScan && h.Kind == ""
}

func (Scan) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	var parts []disk.Part
	buf := make([]byte, 1<<20)
	size := obj.Size()
	if n, err := obj.ReadAt(buf[:min(headLen, size)], 0); err != nil && err != io.EOF || random(buf[:n]) {
		return nil, err
	}
	for at, next := int64(0), int64(0); at < size; at += int64(len(buf)) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := obj.ReadAt(buf, at)
		if err != nil && err != io.EOF {
			return nil, err
		}
		for i := 0; i+magicAt+4 <= n; i += align {
			off := at + int64(i)
			if off < next || string(buf[i+magicAt:i+magicAt+4]) != "ECEC" {
				continue
			}
			h, err := parse(io.NewSectionReader(obj, off, size-off), size-off)
			if err != nil {
				continue
			}
			parts = append(parts, disk.Part{Path: fmt.Sprintf("rom%d.nb0", len(parts)+1), Off: off, Len: int64(h.size)})
			next = off + int64(h.size)
		}
	}
	if len(parts) == 0 || parts[0].Len == size {
		return nil, nil
	}
	// Of no kind, for what is between ROMs to be looked into too.
	return disk.Split(ctx, obj, emit, parts, 0, "")
}

// random reports whether b's bytes past a plain header are uniform, by chi-square.
func random(b []byte) bool {
	if len(b) < headLen {
		return false
	}
	var counts [256]int
	for _, c := range b[skipped:] {
		counts[c]++
	}
	want := float64(len(b)-skipped) / 256
	chi := 0.0
	for _, n := range counts {
		d := float64(n) - want
		chi += d * d / want
	}
	return chi < maxChi
}

// Analyzer splits a ROM into its files and its modules' sections. Modules are not put together as
// PE files: the ROM has not all of their headers.
type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "files and sections analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return len(head) >= magicAt+4 && string(head[magicAt:magicAt+4]) == "ECEC"
}

type part struct {
	off, n     int64
	path, kind string
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	h, err := parse(obj, obj.Size())
	if err != nil {
		return nil, err
	}
	if int64(h.size) != obj.Size() {
		return nil, nil // more after it: Scan's
	}
	b := make([]byte, obj.Size())
	if n, err := obj.ReadAt(b, 0); n < len(b) {
		return nil, err
	}
	parts, err := h.parts(b)
	if err != nil {
		return nil, err
	}
	var s splice.Builder
	done := int64(0)
	for _, p := range parts {
		// Parts over another (modules may share data) are left to the first.
		if p.off < done || p.n <= reassemble.MaxInline {
			continue
		}
		s.Literal(b[done:p.off])
		in := emit.ChildAsync(io.NewSectionReader(obj, p.off, p.n), reassemble.Hint{Path: p.path, Kind: p.kind, Synthetic: p.kind != ""})
		s.Entry(s.Pending(in, p.n), reassemble.Entry{Path: p.path, Kind: p.kind})
		done = p.off + p.n
	}
	s.Literal(b[done:])
	return s.Finish(emit)
}

func (h header) parts(b []byte) ([]part, error) {
	le := binary.LittleEndian
	at := func(addr uint32, n int64) ([]byte, int64, error) {
		off := int64(addr - h.first)
		if off+n > int64(len(b)) {
			return nil, 0, fmt.Errorf("address %#x is not in the ROM", addr)
		}
		return b[off : off+n], off, nil
	}
	name := func(addr uint32) (string, error) {
		s, off, err := at(addr, 1)
		if err != nil {
			return "", err
		}
		s, _, _ = bytes.Cut(b[off:min(off+260, int64(len(b)))], []byte{0})
		for _, c := range s {
			if c <= ' ' && c != ' ' || c > '~' || c == '/' || c == '\\' {
				return "", fmt.Errorf("name %q", s)
			}
		}
		return string(s), nil
	}
	var parts []part
	add := func(addr, n uint32, path string, packed bool) error {
		if n == 0 {
			return nil
		}
		_, off, err := at(addr, int64(n))
		kind := ""
		if packed {
			kind = celzx.Kind
		}
		parts = append(parts, part{off, int64(n), path, kind})
		return err
	}
	toc := b[h.toc:]
	for range h.modules {
		m := toc[:moduleLen]
		toc = toc[moduleLen:]
		nm, err := name(le.Uint32(m[16:]))
		if err != nil {
			return nil, err
		}
		e, _, err := at(le.Uint32(m[20:]), 2)
		if err != nil {
			return nil, err
		}
		count := int64(le.Uint16(e))
		secs, _, err := at(le.Uint32(m[24:]), count*sectionLen)
		if err != nil {
			return nil, err
		}
		for i := range count {
			s := secs[i*sectionLen:]
			if err := add(le.Uint32(s[12:]), le.Uint32(s[8:]), fmt.Sprintf("modules/%s/%d", nm, i), le.Uint32(s[20:])&compressed != 0); err != nil {
				return nil, err
			}
		}
	}
	for range h.files {
		f := toc[:fileLen]
		toc = toc[fileLen:]
		nm, err := name(le.Uint32(f[20:]))
		if err != nil {
			return nil, err
		}
		if err := add(le.Uint32(f[24:]), le.Uint32(f[16:]), "files/"+nm, le.Uint32(f[12:]) != le.Uint32(f[16:])); err != nil {
			return nil, err
		}
	}
	slices.SortStableFunc(parts, func(a, b part) int { return cmp.Compare(a.off, b.off) })
	return parts, nil
}
