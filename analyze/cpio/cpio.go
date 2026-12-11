// Package cpio decomposes cpio archives in the newc format ("070701", or "070702" with
// checksums), as Linux initramfs images use, into their regular files. Concatenated archives
// are followed to the end.
package cpio

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "cpio", Version: 1}

const headerLen = 110

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func isMagic(b []byte) bool {
	return bytes.HasPrefix(b, []byte("070701")) || bytes.HasPrefix(b, []byte("070702"))
}

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= headerLen && isMagic(head)
}

type header struct {
	mode, fileSize, nameSize int64
}

func parseHeader(h []byte) (header, error) {
	if !isMagic(h) {
		return header{}, errors.New("bad magic")
	}
	field := func(i int) (int64, error) {
		return strconv.ParseInt(string(h[6+8*i:14+8*i]), 16, 64)
	}
	var r header
	var err error
	if r.mode, err = field(1); err != nil {
		return r, err
	}
	if r.fileSize, err = field(6); err != nil {
		return r, err
	}
	if r.nameSize, err = field(11); err != nil {
		return r, err
	}
	return r, nil
}

func align4(n int64) int64 { return (n + 3) &^ 3 }

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	var b splice.Builder
	var done int64
	literal := func(end int64) error {
		p := make([]byte, end-done)
		if _, err := obj.ReadAt(p, done); err != nil && err != io.EOF {
			return err
		}
		b.Literal(p)
		done = end
		return nil
	}
	hdr := make([]byte, headerLen)
	members := 0
	for off := int64(0); off+headerLen <= size; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := obj.ReadAt(hdr, off); err != nil {
			return nil, err
		}
		if !isMagic(hdr) {
			if members == 0 {
				return nil, errors.New("bad magic")
			}
			// Between concatenated archives there may be zero padding.
			next, ok := skipZeros(obj, off, size)
			if !ok {
				break
			}
			off = next
			continue
		}
		h, err := parseHeader(hdr)
		if err != nil {
			return nil, fmt.Errorf("header at %d: %w", off, err)
		}
		if h.nameSize <= 0 || h.fileSize < 0 {
			return nil, fmt.Errorf("header at %d: bad sizes", off)
		}
		name := make([]byte, h.nameSize)
		if _, err := obj.ReadAt(name, off+headerLen); err != nil {
			return nil, err
		}
		path := string(bytes.TrimRight(name, "\x00"))
		data := off + align4(headerLen+h.nameSize)
		next := data + align4(h.fileSize)
		if data+h.fileSize > size {
			return nil, fmt.Errorf("%s runs past the end of the archive", path)
		}
		if h.mode&0o170000 == 0o100000 && h.fileSize > 0 {
			if err := literal(data); err != nil {
				return nil, err
			}
			in, err := emit.Child(io.NewSectionReader(obj, data, h.fileSize), reassemble.Hint{Path: path})
			if err != nil {
				return nil, err
			}
			b.Entry(b.Input(in, 0, h.fileSize), reassemble.Entry{Path: path, Mode: strconv.FormatInt(h.mode&0o7777, 8)})
			done = data + h.fileSize
			members++
		}
		off = min(next, size)
	}
	if members == 0 {
		return nil, errors.New("no regular files")
	}
	if err := literal(size); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}

// skipZeros finds the next 4-aligned header after zero padding at off.
func skipZeros(obj reassemble.Object, off, size int64) (int64, bool) {
	buf := make([]byte, 4)
	for ; off+headerLen <= size; off += 4 {
		if _, err := obj.ReadAt(buf, off); err != nil {
			return 0, false
		}
		if string(buf) == "0707" {
			return off, true
		}
		if !bytes.Equal(buf, []byte{0, 0, 0, 0}) {
			return 0, false
		}
	}
	return 0, false
}
