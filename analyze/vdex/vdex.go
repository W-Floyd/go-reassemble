// Package vdex decomposes VDEX files (versions 019, 021 and 027: Android 9 and later), which hold what
// is known of an app's verified code, into the DEX files in them, the same as their package's: as a
// splice@1 of those and the rest, the header and what the verifier and class lookup keep, or, of
// compact DEX files, as a cdex of them and the DEX files they were made from: cdex@1, or cdex@2 of
// 019 and 021, which are opened only if compact.
//
// A DEX container (DEX 041) is one file, of one DEX file or more, each with a CRC-32 of its own here.
//
// The header of 027 says how many sections there are, and each one's kind, offset and size. One has
// a CRC-32 for each DEX file, and one the files, each at a multiple of 4 bytes. They are the
// package's own, to the byte, unless they are compact DEX, rewritten to share data: those are turned
// back, and the CRC-32s say if that gave the package's own. A VDEX file stays whole if it did not,
// as does one that holds no DEX files, the package having them.
package vdex

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/W-Floyd/go-dex"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/cdex"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "vdex", Version: 4}

const (
	magic      = "vdex027\x00"
	headerLen  = 12
	sectionLen = 12
	// maxSections is past the four there are.
	maxSections = 16
	// maxFiles is far past any package's.
	maxFiles = 1 << 12
	// maxLiteral is how much may be in no DEX file, which is read at once: a few percent of one.
	maxLiteral = 64 << 20

	checksums = 0 // kinds of section
	files     = 1

	dexHeader = 0x70
	dexSizeAt = 0x20
	dexNewest = "041"
	// dexContainer is the version from which a file is a container of one DEX file or more, that share
	// data, one after another. Each has a longer header, with the container's size and its place there.
	dexContainer    = "041"
	containerHeader = 0x78
	containerSizeAt = 0x70
	headerOffsetAt  = 0x74
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "members analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	if isOld(head) {
		return true
	}
	l, err := parse(head)
	if err != nil {
		return false
	}
	if l.off+8 > int64(len(head)) {
		return true // for Analyze to see
	}
	return isDex(head[l.off:]) || isCompact(head[l.off:])
}

// SniffVersion is raised with versions 2 to 4, for what those sniff as well.
func (Analyzer) SniffVersion() int { return 4 }

// isOld reports whether b starts a VDEX file of Android 9 to 11 with DEX files in it.
func isOld(b []byte) bool {
	return len(b) >= 16 && (string(b[:8]) == "vdex019\x00" || string(b[:8]) == "vdex021\x00") &&
		string(b[8:12]) == "002\x00" && binary.LittleEndian.Uint32(b[12:]) > 0
}

func isCompact(b []byte) bool { return bytes.HasPrefix(b, []byte("cdex001\x00")) }

// isDex reports whether b starts a DEX file of a version that is known.
func isDex(b []byte) bool {
	return len(b) >= 8 && string(b[:4]) == "dex\n" && b[7] == 0 && string(b[4:7]) >= "035" && string(b[4:7]) <= dexNewest
}

// layout is where a VDEX file's n DEX files are.
type layout struct {
	n        int
	sums     int64 // where their CRC-32s are
	off, end int64
}

// tableLen is how long the header and sections of the file h starts are.
func tableLen(h []byte) (int, error) {
	if len(h) < headerLen || string(h[:len(magic)]) != magic {
		return 0, errors.New("bad magic")
	}
	n := binary.LittleEndian.Uint32(h[8:])
	if n == 0 || n > maxSections {
		return 0, fmt.Errorf("%d sections", n)
	}
	return headerLen + int(n)*sectionLen, nil
}

func parse(h []byte) (layout, error) {
	var l layout
	end, err := tableLen(h)
	if err != nil {
		return l, err
	}
	if len(h) < end {
		return l, errors.New("cut short")
	}
	le := binary.LittleEndian
	for s := h[headerLen:end]; len(s) > 0; s = s[sectionLen:] {
		off, size := int64(le.Uint32(s[4:])), int64(le.Uint32(s[8:]))
		switch le.Uint32(s) {
		case checksums:
			if size%4 != 0 || size/4 > maxFiles {
				return l, fmt.Errorf("%d bytes of checksums", size)
			}
			l.n, l.sums = int(size/4), off
		case files:
			l.off, l.end = off, off+size
		}
	}
	if l.n == 0 || l.off == l.end {
		return l, errors.New("no DEX files")
	}
	if l.off < int64(end) {
		return l, fmt.Errorf("DEX files at %d, in the header", l.off)
	}
	return l, nil
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	h := make([]byte, 16)
	if _, err := obj.ReadAt(h, 0); err != nil && err != io.EOF {
		return nil, err
	}
	if isOld(h) {
		return compact(obj, cdex.ID2, cdex.Params2{}, emit)
	}
	if l, err := compactAt(obj); err != nil {
		return nil, err
	} else if l != nil {
		return compact(obj, cdex.ID, cdex.Params{At: l.off}, emit)
	}
	spans := func(span func(reassemble.Span) error) error {
		r := io.NewSectionReader(obj, 0, obj.Size())
		return walk(ctx, r, func(n int64) (int64, error) {
			at, _ := r.Seek(0, io.SeekCurrent)
			n = min(n, r.Size()-at)
			_, err := r.Seek(n, io.SeekCurrent)
			return n, err
		}, obj.Size(), span)
	}
	// Refused before a member is stored: it reads headers only.
	if err := spans(func(reassemble.Span) error { return nil }); err != nil {
		return nil, err
	}
	return splice.FromSpans(obj, emit, spans)
}

// Stream reports the members Analyze would emit, reading the file once.
func (Analyzer) Stream(ctx context.Context, r io.Reader, size int64, span func(reassemble.Span) error) error {
	buf := make([]byte, 256<<10)
	return walk(ctx, r, func(n int64) (int64, error) {
		return io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{io.LimitReader(r, n)}, buf)
	}, size, span)
}

// dexName is what the package names its DEX file i.
func dexName(i int) string {
	if i == 0 {
		return "classes.dex"
	}
	return fmt.Sprintf("classes%d.dex", i+1)
}

// compactAt is the layout of obj if its DEX files are compact, else nil.
func compactAt(obj reassemble.Object) (*layout, error) {
	h := make([]byte, headerLen+maxSections*sectionLen)
	n, err := obj.ReadAt(h, 0)
	if err != nil && err != io.EOF {
		return nil, err
	}
	l, err := parse(h[:n])
	if err != nil {
		return nil, err
	}
	if l.end > obj.Size() || l.sums+4*int64(l.n) > obj.Size() {
		return nil, errors.New("sections run past the end")
	}
	b := make([]byte, 8)
	if l.end-l.off < int64(len(b)) {
		return nil, nil
	}
	if _, err := obj.ReadAt(b, l.off); err != nil && err != io.EOF {
		return nil, err
	}
	if !isCompact(b) {
		return nil, nil
	}
	return &l, nil
}

// compact is obj, whose DEX files are compact, as made by op of those they were made from.
func compact(obj reassemble.Object, op reassemble.OpID, params any, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	if size > cdex.MaxInputs/4 {
		return nil, fmt.Errorf("%d bytes of compact DEX", size)
	}
	b := make([]byte, size)
	if _, err := obj.ReadAt(b, 0); err != nil && err != io.EOF {
		return nil, err
	}
	v, err := dex.SplitVDEX(b)
	if err != nil {
		return nil, err
	}
	if v.Section == nil {
		return nil, errors.New("DEX files are not compact")
	}
	if len(v.Rest) > maxLiteral {
		return nil, fmt.Errorf("%d bytes in no DEX file", len(v.Rest))
	}
	files, err := dex.Expand(v.Section, v.Sums)
	if err != nil {
		return nil, err
	}
	if len(files) != len(v.Sums) {
		return nil, fmt.Errorf("%d DEX files, want %d", len(files), len(v.Sums))
	}
	dexes := make([][]byte, len(files))
	for i, f := range files {
		if !f.Exact {
			return nil, fmt.Errorf("DEX file %d is not laid out in a way that is known", i)
		}
		dexes[i] = f.DEX
	}
	side, err := dex.Analyze(v.Section, dexes)
	if err != nil {
		return nil, err
	}
	var waits []func() (reassemble.InputSpec, error)
	var entries []reassemble.Entry
	for i, d := range dexes {
		name := dexName(i)
		waits = append(waits, emit.ChildAsync(io.NewSectionReader(bytes.NewReader(d), 0, int64(len(d))), reassemble.Hint{Path: name}))
		entries = append(entries, reassemble.Entry{Input: 2 + i, Path: name})
	}
	inputs := make([]reassemble.InputSpec, 2, 2+len(dexes))
	if len(side) <= reassemble.MaxInline {
		inputs[0], err = emit.Data(side)
	} else {
		inputs[0], err = emit.Raw(bytes.NewReader(side))
	}
	if err != nil {
		return nil, err
	}
	if inputs[1], err = emit.Raw(bytes.NewReader(v.Rest)); err != nil {
		return nil, err
	}
	for _, wait := range waits {
		in, err := wait()
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, in)
	}
	// Verified: Analyze made the section of dexes and side, and SplitVDEX the file of its parts, and
	// both compared them.
	return &reassemble.Proposal{Op: op, Params: params, Inputs: inputs, Entries: entries, Verified: true}, nil
}

// walk reports the spans of the file in r, of size bytes, or -1 if only its end will tell. skip
// passes over n bytes of r, or what is left of it, and returns how many.
func walk(ctx context.Context, r io.Reader, skip func(n int64) (int64, error), size int64, span func(reassemble.Span) error) error {
	h := make([]byte, headerLen, headerLen+maxSections*sectionLen)
	if _, err := io.ReadFull(r, h); err != nil {
		return err
	}
	n, err := tableLen(h)
	if err != nil {
		return err
	}
	h = h[:n]
	if _, err := io.ReadFull(r, h[headerLen:]); err != nil {
		return err
	}
	l, err := parse(h)
	if err != nil {
		return err
	}
	if size >= 0 && l.end > size {
		return errors.New("DEX files run past the end")
	}
	if loose := size - (l.end - l.off); loose > maxLiteral {
		return fmt.Errorf("%d bytes in no DEX file", loose)
	}
	at, done := int64(n), int64(0)
	pass := func(n int64) error {
		k, err := skip(n)
		if at += k; err == nil && k < n {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	if err := pass(l.off - at); err != nil {
		return err
	}
	fh := make([]byte, containerHeader)
	// header reads a DEX file's header, and returns how long that is, and its container, 0 if in none.
	header := func(i int) (length, container int64, err error) {
		if i >= l.n {
			return 0, 0, fmt.Errorf("more DEX files than %d", l.n)
		}
		if at+dexHeader > l.end {
			return 0, 0, fmt.Errorf("%d DEX files, want %d", i, l.n)
		}
		if _, err := io.ReadFull(r, fh[:dexHeader]); err != nil {
			return 0, 0, err
		}
		if !isDex(fh) {
			return 0, 0, fmt.Errorf("DEX file %d is %q", i, fh[:8])
		}
		n, left := int64(dexHeader), l.end-at
		if string(fh[4:7]) >= dexContainer {
			if n = containerHeader; n > left {
				return 0, 0, fmt.Errorf("DEX file %d is cut short", i)
			}
			if _, err := io.ReadFull(r, fh[dexHeader:]); err != nil {
				return 0, 0, err
			}
			container = int64(binary.LittleEndian.Uint32(fh[containerSizeAt:]))
		}
		length = int64(binary.LittleEndian.Uint32(fh[dexSizeAt:]))
		if length < n || length > left {
			return 0, 0, fmt.Errorf("DEX file %d is %d bytes, of %d left", i, length, left)
		}
		if n == containerHeader && container < length {
			return 0, 0, fmt.Errorf("DEX file %d is %d bytes, of a container of %d", i, length, container)
		}
		at += n
		return length, container, nil
	}
	for i, file := 0, 0; i < l.n; file++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := pass(-(at - l.off) & 3); err != nil {
			return err
		}
		start := at
		length, container, err := header(i)
		if err != nil {
			return err
		}
		whole := length
		if container > 0 {
			whole = container
		}
		if whole > l.end-start {
			return fmt.Errorf("a container of %d bytes, of %d left", whole, l.end-start)
		}
		if start > done {
			if err := span(reassemble.Span{Off: done, Len: start - done}); err != nil {
				return err
			}
		}
		// Not final if the rest of a container is yet to be checked.
		if err := span(reassemble.Span{Off: start, Len: whole, Member: &reassemble.Entry{Path: dexName(file)}, Final: whole == length}); err != nil {
			return err
		}
		// The DEX files of a container fill it, and each says where it is.
		for off := int64(0); ; {
			if in := int64(binary.LittleEndian.Uint32(fh[headerOffsetAt:])); container > 0 && in != off {
				return fmt.Errorf("DEX file %d is at %d of its container, says %d", i, off, in)
			}
			i++
			off += length
			if err := pass(start + off - at); err != nil {
				return err
			}
			if off == whole {
				break
			}
			if off > whole || off&3 != 0 { // which Android would have padded
				return fmt.Errorf("DEX files to %d of a container of %d", off, whole)
			}
			var c int64
			if length, c, err = header(i); err != nil {
				return err
			}
			if c != container {
				return fmt.Errorf("DEX file %d is of a container of %d, not %d", i, c, container)
			}
		}
		done = at
	}
	if l.end-done >= 4 {
		return fmt.Errorf("%d bytes after the last DEX file", l.end-done)
	}
	if size < 0 {
		k, err := skip(math.MaxInt64)
		if err != nil {
			return err
		}
		size = at + k
	}
	if size > done {
		return span(reassemble.Span{Off: done, Len: size - done})
	}
	return nil
}
