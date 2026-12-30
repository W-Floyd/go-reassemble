// Package vdex decomposes VDEX files (version 027), which hold what is known of an app's
// verified code, into the DEX files in them, as a splice@1 of those and the rest: the header, and
// what the verifier and class lookup keep.
//
// The header says how many sections there are, and each one's kind, offset and size. One has a
// CRC-32 for each DEX file, and one the files, each at a multiple of 4 bytes. They are the
// package's own, to the byte, unless they are compact DEX, rewritten to share data. A VDEX file of
// those stays whole, as does one that holds none, the package having them.
package vdex

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "vdex", Version: 1}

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
	// dexNewest is the last version of DEX whose files are each whole: from 041, several share data.
	dexNewest = "040"
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "members analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	l, err := parse(head)
	if err != nil {
		return false
	}
	if l.off+8 > int64(len(head)) {
		return true // for Analyze to see
	}
	return isDex(head[l.off:])
}

// isDex reports whether b starts a DEX file that is whole on its own.
func isDex(b []byte) bool {
	return len(b) >= 8 && string(b[:4]) == "dex\n" && b[7] == 0 && string(b[4:7]) >= "035" && string(b[4:7]) <= dexNewest
}

// layout is where a VDEX file's n DEX files are.
type layout struct {
	n        int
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
			l.n = int(size / 4)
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
	return splice.FromSpans(obj, emit, func(span func(reassemble.Span) error) error {
		r := io.NewSectionReader(obj, 0, obj.Size())
		return walk(ctx, r, func(n int64) (int64, error) {
			at, _ := r.Seek(0, io.SeekCurrent)
			n = min(n, r.Size()-at)
			_, err := r.Seek(n, io.SeekCurrent)
			return n, err
		}, obj.Size(), span)
	})
}

// Stream reports the members Analyze would emit, reading the file once.
func (Analyzer) Stream(ctx context.Context, r io.Reader, size int64, span func(reassemble.Span) error) error {
	buf := make([]byte, 256<<10)
	return walk(ctx, r, func(n int64) (int64, error) {
		return io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{io.LimitReader(r, n)}, buf)
	}, size, span)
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
	fh := make([]byte, dexHeader)
	for i := range l.n {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := pass(-(at - l.off) & 3); err != nil {
			return err
		}
		if at+dexHeader > l.end {
			return fmt.Errorf("%d DEX files, want %d", i, l.n)
		}
		if _, err := io.ReadFull(r, fh); err != nil {
			return err
		}
		if !isDex(fh) {
			return fmt.Errorf("DEX file %d is %q", i, fh[:8])
		}
		length := int64(binary.LittleEndian.Uint32(fh[dexSizeAt:]))
		if length < dexHeader || length > l.end-at {
			return fmt.Errorf("DEX file %d is %d bytes, of %d left", i, length, l.end-at)
		}
		name := "classes.dex" // as the package names them
		if i > 0 {
			name = fmt.Sprintf("classes%d.dex", i+1)
		}
		if at > done {
			if err := span(reassemble.Span{Off: done, Len: at - done}); err != nil {
				return err
			}
		}
		if err := span(reassemble.Span{Off: at, Len: length, Member: &reassemble.Entry{Path: name}, Final: true}); err != nil {
			return err
		}
		at += dexHeader
		if err := pass(length - dexHeader); err != nil {
			return err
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
