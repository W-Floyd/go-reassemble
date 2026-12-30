// Package tar decomposes tar archives into their regular files, as a splice@1 of the files
// and the archive's own headers and padding.
package tar

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/kimage"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "tar", Version: 2} // 2 lists empty files and hard links

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "members analyzed at once (ChildAsync)" }

// Relists: version 1 left out empty files and hard links.
func (Analyzer) Relists() (from, to int) { return 1, 2 }

func (Analyzer) Structure(kind string) bool { return false }

// Sniff accepts a ustar or GNU magic, or a pre-POSIX header whose checksum is right, but
// for a kernel's headers, which kimage has stay whole.
func (Analyzer) Sniff(head []byte, size int64, hint reassemble.Hint) bool {
	if len(head) < 512 || size < 1024 || hint.Kind == kimage.KindHeaders {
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
	return splice.FromSpans(obj, emit, func(span func(reassemble.Span) error) error {
		c := &counter{r: io.NewSectionReader(obj, 0, obj.Size())}
		return walk(ctx, c, func() int64 { return c.n }, false, obj.Size(), span)
	})
}

// Stream reports the members Analyze would emit, reading the archive once.
func (Analyzer) Stream(ctx context.Context, r io.Reader, size int64, span func(reassemble.Span) error) error {
	c := &readCounter{r: r}
	return walk(ctx, c, func() int64 { return c.n }, true, size, span)
}

// walk reports the spans of the archive r, which pos says how much of has been read; through
// says to read members through, not leave them to archive/tar to skip.
func walk(ctx context.Context, r io.Reader, pos func() int64, through bool, size int64, span func(reassemble.Span) error) error {
	tr := tar.NewReader(r)
	var buf []byte
	if through {
		buf = make([]byte, 256<<10)
	}
	var done int64
	files := map[string]*reassemble.Entry{} // the last of each name, for the links to it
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
		e := &reassemble.Entry{Path: h.Name, Mode: strconv.FormatInt(h.Mode, 8)}
		name := path.Clean(h.Name)
		if h.Typeflag == tar.TypeLink {
			// To a file not listed, sparse or in another archive, it is not either.
			if of := files[path.Clean(h.Linkname)]; of != nil {
				if err := span(reassemble.Span{Member: e, Link: of}); err != nil {
					return err
				}
				files[name] = e
			}
			continue
		}
		if !contiguous(h) || h.Size == 0 && strings.HasSuffix(h.Name, "/") {
			delete(files, name)
			continue
		}
		files[name] = e
		if h.Size == 0 {
			if err := span(reassemble.Span{Member: e, Final: true}); err != nil {
				return err
			}
			continue
		}
		start := pos()
		if size >= 0 && start+h.Size > size {
			return fmt.Errorf("%s runs past the end of the archive", h.Name)
		}
		if start > done {
			if err := span(reassemble.Span{Off: done, Len: start - done}); err != nil {
				return err
			}
		}
		if err := span(reassemble.Span{Off: start, Len: h.Size, Member: e, Final: true}); err != nil {
			return err
		}
		if through { // in large pieces: archive/tar would skip it 8 KiB at a time
			if _, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, tr, buf); err != nil {
				return err
			}
		}
		done = start + h.Size
	}
	if len(files) == 0 {
		return errors.New("no regular files")
	}
	if size < 0 {
		if _, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, r, buf); err != nil {
			return err
		}
		size = pos()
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
