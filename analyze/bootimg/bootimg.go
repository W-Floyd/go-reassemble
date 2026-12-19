// Package bootimg decomposes boot images (the ANDROID! header, versions 0 to 4) into their
// kernel, ramdisk and the other page-aligned sections, as a splice@1 of the sections and the
// image's own header and padding.
package bootimg

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "bootimg", Version: 1}

const (
	magic  = "ANDROID!"
	pageV3 = 4096 // v3 and v4 fix the page size instead of storing it
	// headRead covers the largest header: v4's signature size is at 1580, v2's dtb size at 1648.
	headRead = 1664
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "sections analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= 64 && bytes.HasPrefix(head, []byte(magic))
}

type section struct {
	name string
	size int64
}

// layout returns the page size and the sections, in file order, that the header h declares.
func layout(h []byte) (int64, []section, error) {
	le := func(off int) int64 {
		if off+4 > len(h) {
			return -1
		}
		return int64(binary.LittleEndian.Uint32(h[off:]))
	}
	ver := le(40)
	dtSize := int64(0)
	if ver > 4 { // a pre-versioned header holds the device-tree table's size here
		dtSize, ver = ver, 0
	}
	if ver >= 3 {
		secs := []section{{"kernel", le(8)}, {"ramdisk", le(12)}}
		if ver == 4 {
			secs = append(secs, section{"boot_signature", le(1580)})
		}
		return pageV3, secs, check(secs)
	}
	page := le(36)
	if page < 512 || page > 1<<16 || page&(page-1) != 0 {
		return 0, nil, fmt.Errorf("page size %d", page)
	}
	secs := []section{{"kernel", le(8)}, {"ramdisk", le(16)}, {"second", le(24)}, {"dt", dtSize}}
	if ver >= 1 {
		secs = append(secs, section{"recovery_dtbo", le(1632)})
	}
	if ver >= 2 {
		secs = append(secs, section{"dtb", le(1648)})
	}
	return page, secs, check(secs)
}

func check(secs []section) error {
	for _, s := range secs {
		if s.size < 0 {
			return errors.New("header too short")
		}
	}
	return nil
}

func align(n, page int64) int64 { return (n + page - 1) / page * page }

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	h := make([]byte, min(size, headRead))
	if _, err := obj.ReadAt(h, 0); err != nil && err != io.EOF {
		return nil, err
	}
	if !bytes.HasPrefix(h, []byte(magic)) {
		return nil, errors.New("bad magic")
	}
	page, secs, err := layout(h)
	if err != nil {
		return nil, err
	}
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
	sections := 0
	off := page // after the header's page
	for _, s := range secs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if s.size == 0 {
			continue
		}
		if off+s.size > size {
			return nil, fmt.Errorf("%s runs past the end of the image", s.name)
		}
		if err := literal(off); err != nil {
			return nil, err
		}
		in := emit.ChildAsync(io.NewSectionReader(obj, off, s.size), reassemble.Hint{Path: s.name})
		b.Entry(b.Pending(in, s.size), reassemble.Entry{Path: s.name})
		done = off + s.size
		off += align(s.size, page)
		sections++
	}
	if sections == 0 {
		return nil, errors.New("no sections")
	}
	if err := literal(size); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}
