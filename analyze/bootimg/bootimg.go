// Package bootimg decomposes boot images (the ANDROID! header, versions 0 to 4, and VNDRBOOT, 3
// and 4) into their kernel, ramdisks and the other page-aligned sections, as a splice@1 of the
// sections and the image's own header and padding.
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

// ID is at version 2 since vendor boot images are decomposed.
var ID = reassemble.OpID{Name: "bootimg", Version: 2}

const (
	magic  = "ANDROID!"
	pageV3 = 4096 // v3 and v4 fix the page size instead of storing it
	// headRead covers the largest header, a vendor boot image's.
	headRead = vendorV4
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

// SniffVersion is raised with version 2, for what that sniffs as well.
func (Analyzer) SniffVersion() int { return 2 }

func (Analyzer) Parallel() string { return "sections analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= 64 && bytes.HasPrefix(head, []byte(magic)) || size >= vendorV3 && bytes.HasPrefix(head, []byte(vendorMagic))
}

type section struct {
	name string
	size int64
	off  int64 // set once all sizes are known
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
		secs := []section{{name: "kernel", size: le(8)}, {name: "ramdisk", size: le(12)}}
		if ver == 4 {
			secs = append(secs, section{name: "boot_signature", size: le(1580)})
		}
		return pageV3, secs, check(secs)
	}
	page := le(36)
	if page < 512 || page > 1<<16 || page&(page-1) != 0 {
		return 0, nil, fmt.Errorf("page size %d", page)
	}
	secs := []section{{name: "kernel", size: le(8)}, {name: "ramdisk", size: le(16)}, {name: "second", size: le(24)}, {name: "dt", size: dtSize}}
	if ver >= 1 {
		secs = append(secs, section{name: "recovery_dtbo", size: le(1632)})
	}
	if ver >= 2 {
		secs = append(secs, section{name: "dtb", size: le(1648)})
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
	h := make([]byte, min(obj.Size(), headRead))
	if _, err := obj.ReadAt(h, 0); err != nil && err != io.EOF {
		return nil, err
	}
	var secs []section
	var err error
	switch {
	case bytes.HasPrefix(h, []byte(magic)):
		secs, err = bootSections(h)
	case bytes.HasPrefix(h, []byte(vendorMagic)):
		secs, err = vendorSections(obj, h)
	default:
		err = errors.New("bad magic")
	}
	if err != nil {
		return nil, err
	}
	return cut(ctx, obj, emit, secs)
}

// bootSections are those that the header h declares, where they are in the file.
func bootSections(h []byte) ([]section, error) {
	page, secs, err := layout(h)
	if err != nil {
		return nil, err
	}
	off := page // after the header's page
	for i := range secs {
		secs[i].off = off
		off += align(secs[i].size, page)
	}
	return secs, nil
}

// cut is obj as its sections, which are in file order, and the bytes between them.
func cut(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter, secs []section) (*reassemble.Proposal, error) {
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
	sections := 0
	for _, s := range secs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if s.size == 0 {
			continue
		}
		if s.off+s.size > size {
			return nil, fmt.Errorf("%s runs past the end of the image", s.name)
		}
		if err := literal(s.off); err != nil {
			return nil, err
		}
		in := emit.ChildAsync(io.NewSectionReader(obj, s.off, s.size), reassemble.Hint{Path: s.name})
		b.Entry(b.Pending(in, s.size), reassemble.Entry{Path: s.name})
		done = s.off + s.size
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
