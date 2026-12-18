// Package tar decomposes tar archives into their regular files, as a splice@1 of the files
// and the archive's own headers and padding.
package tar

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "tar", Version: 1}

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "members analyzed at once (ChildAsync)" }

// Sniff accepts a ustar or GNU magic, or a pre-POSIX header whose checksum is right.
func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	if len(head) < 512 || size < 1024 {
		return false
	}
	if bytes.HasPrefix(head[257:], []byte("ustar")) {
		return true
	}
	return checksumOK(head[:512])
}

func checksumOK(h []byte) bool {
	want, err := strconv.ParseInt(strings.Trim(string(h[148:156]), " \x00"), 8, 64)
	if err != nil {
		return false
	}
	var sum int64
	for i, c := range h {
		if i >= 148 && i < 156 {
			c = ' '
		}
		sum += int64(c)
	}
	return sum == want
}

// counter tracks how far archive/tar has read, which after Next is where the entry's
// data starts: archive/tar reads whole blocks and never ahead. It seeks, so archive/tar
// skips each entry's data instead of reading it through: the members are read in place
// anyway.
type counter struct {
	r io.ReadSeeker
	n int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *counter) Seek(off int64, whence int) (int64, error) {
	n, err := c.r.Seek(off, whence)
	if err == nil {
		c.n = n
	}
	return n, err
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	c := &counter{r: io.NewSectionReader(obj, 0, obj.Size())}
	tr := tar.NewReader(c)
	var b splice.Builder
	var done int64 // bytes of the archive already in the builder
	literal := func(end int64) error {
		p := make([]byte, end-done)
		if _, err := obj.ReadAt(p, done); err != nil && err != io.EOF {
			return err
		}
		b.Literal(p)
		done = end
		return nil
	}
	members := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if !contiguous(h) || h.Size == 0 {
			continue
		}
		start := c.n
		if start+h.Size > obj.Size() {
			return nil, fmt.Errorf("%s runs past the end of the archive", h.Name)
		}
		if err := literal(start); err != nil {
			return nil, err
		}
		in := emit.ChildAsync(io.NewSectionReader(obj, start, h.Size), reassemble.Hint{Path: h.Name})
		b.Entry(b.Pending(in, h.Size), reassemble.Entry{Path: h.Name, Mode: strconv.FormatInt(h.Mode, 8)})
		done = start + h.Size
		members++
	}
	if members == 0 {
		return nil, fmt.Errorf("no regular files")
	}
	if err := literal(obj.Size()); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}

// Stream reports the members Analyze would emit, reading the archive once.
func (Analyzer) Stream(ctx context.Context, r io.Reader, size int64, span func(reassemble.Span) error) error {
	c := &readCounter{r: r}
	tr := tar.NewReader(c)
	buf := make([]byte, 256<<10)
	var done int64
	members := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if !contiguous(h) || h.Size == 0 {
			continue
		}
		start := c.n
		if size >= 0 && start+h.Size > size {
			return fmt.Errorf("%s runs past the end of the archive", h.Name)
		}
		if start > done {
			if err := span(reassemble.Span{Off: done, Len: start - done}); err != nil {
				return err
			}
		}
		if err := span(reassemble.Span{Off: start, Len: h.Size, Member: &reassemble.Entry{Path: h.Name, Mode: strconv.FormatInt(h.Mode, 8)}, Final: true}); err != nil {
			return err
		}
		// Read through, in large pieces: archive/tar would skip it 8 KiB at a time.
		if _, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, tr, buf); err != nil {
			return err
		}
		done = start + h.Size
		members++
	}
	if members == 0 {
		return fmt.Errorf("no regular files")
	}
	if size < 0 {
		if _, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, c, buf); err != nil {
			return err
		}
		size = c.n
	}
	if size > done {
		return span(reassemble.Span{Off: done, Len: size - done})
	}
	return nil
}

// readCounter tracks how far archive/tar has read: after Next, where the entry's data starts.
type readCounter struct {
	r io.Reader
	n int64
}

func (c *readCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// contiguous reports whether the entry's data is stored as is, in one piece.
func contiguous(h *tar.Header) bool {
	if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
		return false
	}
	for k := range h.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return false
		}
	}
	return true
}
