// Package f3s decomposes QNX FFS3 (f3s) flash filesystem images, version 3.0 and big-endian,
// into their regular files, as a splice@1 of the files' extents and the rest of the image: its
// headers, directories and symlinks, and free space, go into one metadata child.
package f3s

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "f3s", Version: 1}

// KindMetadata marks the child holding what of an image is no file's, as ext4's does.
const KindMetadata = "f3s-metadata"

const (
	unitLen   = 0x10 // of a unit's own header
	unitHead  = 0x28 // with its logical header
	bootLen   = 0x18
	extentLen = 32
	entryLen  = 8 // before a name
	statLen   = 0x14
	magic     = "QSSL_F3S"

	// An extent's offset is a u16 in units of 4 bytes: a unit over 256 KiB would need the byte
	// that is probably above it, which was never seen set.
	alignLog             = 2
	minUnitLog           = 12
	maxUnitLog           = 16 + alignLog
	statusBits           = 0xfc3c // set in every extent's status, which has no others but:
	statusType           = 0x0300
	statusLast           = 0x0080 // in its unit
	statusNoNext         = 0x0002
	none         pointer = 1<<32 - 1

	// maxExtents bounds what is held in memory of an image, and with maxPaths, the bytes of
	// all paths: a long name of a directory is in the path of all that is in it.
	maxExtents = 1 << 20
	maxPaths   = 64 << 20
	maxDepth   = 512
	maxName    = 256 // with its NUL
)

// An extent's type.
const (
	system = 1 + iota
	dirEntry
	fileData
)

// A mode's type.
const (
	directory = 4
	regular   = 8
	symlink   = 10
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "files analyzed at once (ChildAsync)" }

// Sniff declines an image's own metadata child, which starts with its first unit's header. It
// takes little-endian images for Analyze to say why they are refused.
func (Analyzer) Sniff(head []byte, _ int64, hint reassemble.Hint) bool {
	return hint.Kind != KindMetadata && len(head) >= unitLen && head[3] == 0xff && head[6] == 0xff && head[7] == 0xff &&
		(string(head[:3]) == "\x00\x10B" || string(head[:3]) == "\x10\x00L")
}

// pointer is a logical unit and the index of an extent in it.
type pointer uint32

func (p pointer) String() string { return fmt.Sprintf("%d:%d", p>>16, p&0xffff) }

type extent struct {
	at   int64
	next pointer
	n    uint16
	kind uint8
	used bool
}

type file struct {
	path, mode string
	extents    []*extent
	size       int64
}

type image struct {
	obj     io.ReaderAt
	unit    int64
	logical [][]extent // the extents of each unit, by its logical number less 1
	extents int

	files []file
	empty []reassemble.EmptyFile
	paths int
}

var be = binary.BigEndian

func readAt(obj io.ReaderAt, at int64, n int) ([]byte, error) {
	b := make([]byte, n)
	if k, err := obj.ReadAt(b, at); k < n {
		if err == nil || err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return b, nil
}

func blank(b []byte) bool { return len(bytes.Trim(b, "\xff")) == 0 }

func read(ctx context.Context, obj io.ReaderAt, size int64) (*image, error) {
	h, err := readAt(obj, 0, unitLen)
	if err != nil {
		return nil, err
	}
	log := be.Uint16(h[4:])
	switch {
	case h[2] == 'L':
		return nil, errors.New("little-endian")
	case log < minUnitLog || log > maxUnitLog:
		return nil, fmt.Errorf("units of 1<<%d bytes", log)
	}
	img := &image{obj: obj, unit: 1 << log}
	units := size / img.unit
	if size%img.unit != 0 || units < 2 || units > 0xffff {
		return nil, fmt.Errorf("%d bytes, in units of %d", size, img.unit)
	}
	img.logical = make([][]extent, units-1)
	boot := pointer(be.Uint32(h[12:]))
	spare := false
	for u := range units {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, err := readAt(obj, u*img.unit, unitHead)
		if err != nil {
			return nil, err
		}
		if string(h[:4]) != "\x00\x10B\xff" || be.Uint16(h[4:]) != log || !blank(h[6:8]) || pointer(be.Uint32(h[12:])) != boot {
			return nil, fmt.Errorf("unit %d has the header %x", u, h[:unitLen])
		}
		extents, err := img.readExtents(u)
		if err != nil {
			return nil, fmt.Errorf("unit %d: %w", u, err)
		}
		if blank(h[unitLen:]) {
			if spare || len(extents) != 1 || extents[0].kind != system {
				return nil, fmt.Errorf("unit %d is a second spare, or one of %d extents", u, len(extents))
			}
			spare = true
			continue
		}
		n := int64(be.Uint16(h[unitLen+2:]))
		if be.Uint16(h[unitLen:]) != unitHead-unitLen || n < 1 || n >= units || img.logical[n-1] != nil {
			return nil, fmt.Errorf("unit %d is logical unit %d, there twice or not of %d", u, n, units-1)
		}
		img.logical[n-1] = extents
	}
	// One spare, and no number twice or out of range: every logical unit is there.
	if !spare {
		return nil, errors.New("no spare unit")
	}
	return img, img.readTree(ctx, boot, units)
}

// readExtents reads the headers of unit u, which grow down from its end to one that says it is
// the last: data may be right below that.
func (img *image) readExtents(u int64) ([]extent, error) {
	const batch = 64
	start := u * img.unit
	var extents []extent
	var b []byte
	for i, last := int64(0), false; !last; i++ {
		if i%batch == 0 {
			var err error
			if b, err = readAt(img.obj, start+img.unit-(i+batch)*extentLen, batch*extentLen); err != nil {
				return nil, err
			}
		}
		if (i+1)*extentLen > img.unit-unitHead {
			return nil, errors.New("no last extent")
		}
		if img.extents++; img.extents > maxExtents {
			return nil, errors.New("too many extents")
		}
		h := b[(batch-1-i%batch)*extentLen:][:extentLen]
		status := be.Uint32(h)
		e := extent{kind: uint8(status & statusType >> 8), n: be.Uint16(h[22:]), next: pointer(be.Uint32(h[24:]))}
		off := int64(be.Uint16(h[20:])) << alignLog
		e.at = start + off
		last = status&statusLast != 0
		switch {
		case be.Uint32(h[4:]) != status || be.Uint32(h[8:]) != status:
			return nil, fmt.Errorf("extent %d has the statuses %x", i, h[:12])
		case status&^(statusType|statusLast|statusNoNext) != statusBits || e.kind == 0:
			return nil, fmt.Errorf("extent %d has the status %#x", i, status)
		case (status&statusNoNext != 0) != (e.next == none):
			return nil, fmt.Errorf("extent %d has the status %#x, and %v next", i, status, e.next)
		case !blank(h[12:19]) || h[19] != 0:
			return nil, fmt.Errorf("extent %d has %x before its offset", i, h[12:20])
		case pointer(be.Uint32(h[28:])) != none:
			return nil, fmt.Errorf("extent %d is superseded", i)
		case e.kind != system && off < unitHead:
			return nil, fmt.Errorf("extent %d is in the unit's header", i)
		}
		extents = append(extents, e)
	}
	top := start + img.unit - int64(len(extents))*extentLen
	byPlace := make([]extent, 0, len(extents))
	for i, e := range extents {
		if e.at+int64(e.n) > top {
			return nil, fmt.Errorf("extent %d runs into the headers", i)
		}
		if e.n > 0 {
			byPlace = append(byPlace, e)
		}
	}
	slices.SortFunc(byPlace, func(a, b extent) int { return cmp.Compare(a.at, b.at) })
	for i := 1; i < len(byPlace); i++ {
		if a, b := byPlace[i-1], byPlace[i]; a.at+int64(a.n) > b.at {
			return nil, fmt.Errorf("extents overlap at %d", b.at-start)
		}
	}
	return extents, nil
}

// chain is the extents from p on, all of the kind given. None is in two chains, or in one twice.
func (img *image) chain(p pointer, kind uint8) ([]*extent, error) {
	var es []*extent
	for p != none {
		unit, i := int(p>>16)-1, int(p&0xffff)
		if unit < 0 || unit >= len(img.logical) || i >= len(img.logical[unit]) {
			return nil, fmt.Errorf("no extent %v", p)
		}
		e := &img.logical[unit][i]
		if e.kind != kind {
			return nil, fmt.Errorf("extent %v is of type %d, not %d", p, e.kind, kind)
		}
		if e.used {
			return nil, fmt.Errorf("extent %v is reached twice", p)
		}
		e.used = true
		es = append(es, e)
		p = e.next
	}
	return es, nil
}

func (img *image) readTree(ctx context.Context, boot pointer, units int64) error {
	es, err := img.chain(boot, system)
	if err != nil {
		return fmt.Errorf("the boot record: %w", err)
	}
	if len(es) != 1 || es[0].n != bootLen {
		return errors.New("the boot record is of another size")
	}
	b, err := readAt(img.obj, es[0].at, bootLen)
	if err != nil {
		return err
	}
	switch {
	case be.Uint16(b) != bootLen || string(b[4:12]) != magic:
		return errors.New("no boot record")
	case b[2] != 3 || b[3] != 0:
		return fmt.Errorf("version %d.%d", b[2], b[3])
	case be.Uint16(b[12:]) != 0 || int64(be.Uint16(b[14:])) != units:
		return fmt.Errorf("%d units from %d on, in an image of %d", be.Uint16(b[14:]), be.Uint16(b[12:]), units)
	case be.Uint16(b[16:]) != 1:
		return fmt.Errorf("%d spare units", be.Uint16(b[16:]))
	case be.Uint16(b[18:]) != alignLog:
		return fmt.Errorf("extents aligned to 1<<%d bytes", be.Uint16(b[18:]))
	}
	es, err = img.chain(pointer(be.Uint32(b[20:])), dirEntry)
	if err != nil {
		return fmt.Errorf("the root: %w", err)
	}
	if len(es) != 1 {
		return fmt.Errorf("a root of %d entries", len(es))
	}
	root, err := img.entry(es[0])
	if err != nil {
		return fmt.Errorf("the root: %w", err)
	}
	// Named by where it is mounted.
	at, ok := strings.CutPrefix(root.name, "/")
	if !ok || at != "" && slices.ContainsFunc(strings.Split(at, "/"), badName) {
		return fmt.Errorf("a root named %q", root.name)
	}
	if root.kind != directory {
		return errors.New("the root is no directory")
	}
	return img.walk(ctx, root.content, at, 0)
}

type entry struct {
	name    string
	content pointer
	kind    uint16
	mode    string
}

func badName(s string) bool { return s == "" || s == "." || s == ".." || strings.Contains(s, "/") }

func (img *image) entry(e *extent) (entry, error) {
	b, err := readAt(img.obj, e.at, int(e.n))
	if err != nil {
		return entry{}, err
	}
	if len(b) < entryLen || be.Uint16(b) != entryLen {
		return entry{}, fmt.Errorf("no directory entry in the %d bytes at %d", e.n, e.at)
	}
	n := int(be.Uint16(b[2:]))
	at := entryLen + (n+3)&^3
	if n < 1 || n > maxName || len(b) != at+statLen || be.Uint16(b[at:]) != statLen {
		return entry{}, fmt.Errorf("the directory entry at %d, of %d bytes, has a name of %d", e.at, e.n, n)
	}
	name := b[entryLen:][:n]
	if bytes.IndexByte(name, 0) != n-1 {
		return entry{}, fmt.Errorf("the name %q", name)
	}
	mode := be.Uint16(b[at+2:])
	return entry{string(name[:n-1]), pointer(be.Uint32(b[4:])), mode >> 12, strconv.FormatInt(int64(mode&0o7777), 8)}, nil
}

// walk lists the directory at at, whose entries are from p on.
func (img *image) walk(ctx context.Context, p pointer, at string, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxDepth {
		return fmt.Errorf("directories %d deep", depth)
	}
	es, err := img.chain(p, dirEntry)
	if err != nil {
		return fmt.Errorf("%s: %w", at, err)
	}
	for _, e := range es {
		if e.n == 0 { // an empty directory has one
			continue
		}
		in, err := img.entry(e)
		if err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		if badName(in.name) {
			return fmt.Errorf("%s: a file named %q", at, in.name)
		}
		p := path.Join(at, in.name)
		if img.paths += len(p); img.paths > maxPaths {
			return errors.New("too many names")
		}
		switch in.kind {
		case directory:
			if err := img.walk(ctx, in.content, p, depth+1); err != nil {
				return err
			}
		case regular, symlink:
			data, err := img.chain(in.content, fileData)
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			if in.kind == symlink {
				continue
			}
			f := file{path: p, mode: in.mode, extents: data}
			for _, e := range data {
				f.size += int64(e.n)
			}
			if f.size == 0 {
				img.empty = append(img.empty, reassemble.EmptyFile{Path: p, Mode: in.mode})
				continue
			}
			img.files = append(img.files, f)
		default:
			return fmt.Errorf("%s: a file of type %d", p, in.kind)
		}
	}
	return nil
}

// part is n bytes of a file, from off on, which are at at in the image.
type part struct {
	at, off, n int64
	file       int
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	img, err := read(ctx, obj, obj.Size())
	if err != nil {
		return nil, err
	}
	if len(img.files) == 0 {
		return nil, errors.New("no regular files")
	}
	var parts []part
	waits := make([]func() (reassemble.InputSpec, error), len(img.files))
	for i, f := range img.files {
		var pieces []reassemble.Piece
		off := int64(0)
		for _, e := range f.extents {
			if e.n == 0 {
				continue
			}
			pieces = append(pieces, reassemble.Piece{Off: e.at, Len: int64(e.n)})
			parts = append(parts, part{at: e.at, off: off, n: int64(e.n), file: i})
			off += int64(e.n)
		}
		waits[i] = emit.ChildAsync(io.NewSectionReader(reassemble.NewPieces(obj, pieces), 0, f.size), reassemble.Hint{Path: f.path})
	}

	// Not by a splice.Builder: it holds the rest in memory, and looks through all the inputs
	// for each segment's. Input 0 is the metadata child, known last.
	inputs := make([]reassemble.InputSpec, 1, 1+len(img.files))
	entries := make([]reassemble.Entry, 0, 1+len(img.files))
	input := make([]int, len(img.files))
	byRef := map[reassemble.Ref]int{}
	for i, wait := range waits {
		f := img.files[i]
		in, err := wait()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.path, err)
		}
		input[i] = len(inputs)
		if in.Ref != nil {
			if same, ok := byRef[*in.Ref]; ok {
				input[i] = same
			} else {
				byRef[*in.Ref] = input[i]
			}
		}
		if input[i] == len(inputs) {
			inputs = append(inputs, in)
		}
		entries = append(entries, reassemble.Entry{Input: input[i], Path: f.path, Mode: f.mode})
	}

	slices.SortFunc(parts, func(a, b part) int { return cmp.Compare(a.at, b.at) })
	var segs []splice.Segment
	var rest []reassemble.Piece
	pos, kept := int64(0), int64(0)
	keep := func(to int64) {
		if n := to - pos; n > 0 {
			segs = append(segs, splice.Segment{0, kept, n})
			rest = append(rest, reassemble.Piece{Off: pos, Len: n})
			kept += n
		}
	}
	for _, p := range parts {
		keep(p.at)
		segs = append(segs, splice.Segment{int64(input[p.file]), p.off, p.n})
		pos = p.at + p.n
	}
	keep(obj.Size())
	meta := reassemble.NewPieces(obj, rest)
	hint := reassemble.Hint{Path: obj.Hint().Path + "#" + KindMetadata, Kind: KindMetadata, Synthetic: true}
	if inputs[0], err = emit.Child(io.NewSectionReader(meta, 0, meta.Size()), hint); err != nil {
		return nil, err
	}
	entries = append(entries, reassemble.Entry{Input: 0, Path: hint.Path, Kind: hint.Kind})
	return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: segs}, Inputs: inputs, Entries: entries, Empty: img.empty}, nil
}
