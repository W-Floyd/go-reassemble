// Package singleimg decomposes SINGLE_N_LONELY images, which pack the images to be written to a
// device's partitions, into their files, as a splice@1 of them and the records' headers and
// padding.
//
// A block of 256 bytes has the magic, and one before each file its name and, in the last 8 bytes,
// its size. Zeros follow a file up to a multiple of 4 KiB from its start. A record named
// LONELY_N_SINGLE, of no size, is the last. Nothing has a checksum.
package singleimg

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "singleimg", Version: 1}

const (
	magic     = "SINGLE_N_LONELY\x00"
	trailer   = "LONELY_N_SINGLE"
	headerLen = 256
	sizeAt    = headerLen - 8 // the name is all before
	page      = 4096
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "members analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= 2*headerLen && bytes.HasPrefix(head, []byte(magic))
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

// Stream reports the members Analyze would emit, reading the image once.
func (Analyzer) Stream(ctx context.Context, r io.Reader, size int64, span func(reassemble.Span) error) error {
	buf := make([]byte, 256<<10)
	return walk(ctx, r, func(n int64) (int64, error) {
		return io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{io.LimitReader(r, n)}, buf)
	}, size, span)
}

// walk reports the spans of the image in r, of size bytes, or -1 if only its end will tell. skip
// passes over n bytes of r, or what is left of it, and returns how many.
func walk(ctx context.Context, r io.Reader, skip func(n int64) (int64, error), size int64, span func(reassemble.Span) error) error {
	h := make([]byte, headerLen)
	if _, err := io.ReadFull(r, h); err != nil {
		return err
	}
	if !bytes.HasPrefix(h, []byte(magic)) {
		return errors.New("bad magic")
	}
	limit := size
	if size < 0 {
		limit = math.MaxInt64
	}
	at, done, listed := int64(headerLen), int64(0), false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := io.ReadFull(r, h)
		at += int64(n)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		} else if err != nil {
			return err
		}
		name, _, _ := bytes.Cut(h[:sizeAt], []byte{0})
		if len(name) == 0 || string(name) == trailer {
			break
		}
		length := binary.LittleEndian.Uint64(h[sizeAt:])
		if length > uint64(limit-at) {
			return fmt.Errorf("%q runs past the end of the image", name)
		}
		listed = true
		e, n64 := &reassemble.Entry{Path: string(name)}, int64(length)
		if n64 == 0 {
			if err := span(reassemble.Span{Member: e, Final: true}); err != nil {
				return err
			}
			continue
		}
		if err := span(reassemble.Span{Off: done, Len: at - done}); err != nil {
			return err
		}
		if err := span(reassemble.Span{Off: at, Len: n64, Member: e, Final: true}); err != nil {
			return err
		}
		k, err := skip(n64)
		if err != nil {
			return err
		}
		if at += k; k < n64 {
			return fmt.Errorf("%q runs past the end of the image", name)
		}
		done = at
		k, err = skip(-n64 & (page - 1))
		if err != nil {
			return err
		}
		at += k
	}
	if !listed {
		return errors.New("no files")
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
