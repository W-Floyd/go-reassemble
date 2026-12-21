// Package zlibstream decomposes files of zlib streams (RFC 1950) back to back, such as a
// package's parts compressed a block at a time, into a splice@1 of their headers and Adler-32
// trailers and each stream's raw deflate stream, which the deflate analyzer decomposes in
// turn.
package zlibstream

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/analyze/gzip"
)

// The name is not zlib's: zlib@1 is the op that compresses a stream again.
var ID = reassemble.OpID{Name: "zlib-stream", Version: 1}

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "streams analyzed at once (ChildAsync)" }

// Sniff takes a zlib header (deflate, CM 8, with a window of at most 32 KiB, its check bits
// right, and no preset dictionary, which a stream could not be inflated without) whose stream
// inflates as far as head holds it, to its Adler-32 if it ends there. The header alone passes
// one random file in about 2,000: too weak for the AES analyzer, which takes a key whose
// plaintext some analyzer sniffs, and tries thousands. Random bytes past it fail to inflate
// within a few bytes.
// A raw deflate stream, known as one, can start with bytes that pass for a header.
func (Analyzer) Sniff(head []byte, size int64, hint reassemble.Hint) bool {
	if size < 2+2+4 || hint.Kind == deflate.Kind { // the shortest stream is 2 bytes
		return false
	}
	if _, _, err := header(head); err != nil {
		return false
	}
	zr, err := zlib.NewReader(bytes.NewReader(head))
	if err != nil {
		return false
	}
	_, err = io.Copy(io.Discard, io.LimitReader(zr, sniffInflate))
	return err == nil || errors.Is(err, io.ErrUnexpectedEOF) && int64(len(head)) < size
}

// sniffInflate bounds what Sniff inflates.
const sniffInflate = 1 << 20

// Confirm inflates every stream of r, back to back to its end, each to its Adler-32.
func (Analyzer) Confirm(r io.ReaderAt, size int64) bool {
	br := &counter{r: bufio.NewReader(io.NewSectionReader(r, 0, size))}
	for br.n < size {
		zr, err := zlib.NewReader(br) // a flate.Reader: zlib reads no further than the stream
		if err != nil {
			return false
		}
		if _, err := io.Copy(io.Discard, zr); err != nil {
			return false
		}
	}
	return br.n == size
}

// counter counts the bytes read through it.
type counter struct {
	r *bufio.Reader
	n int64
}

func (c *counter) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	c.n += int64(k)
	return k, err
}

func (c *counter) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}

func header(b []byte) (int, string, error) {
	if len(b) < 2 {
		return 0, "", errors.New("zlib: no header")
	}
	cmf, flg := b[0], b[1]
	switch {
	case cmf&0x0f != 8 || cmf>>4 > 7:
		return 0, "", errors.New("zlib: not deflate")
	case (uint(cmf)<<8|uint(flg))%31 != 0:
		return 0, "", errors.New("zlib: header check")
	case flg&0x20 != 0:
		return 0, "", errors.New("zlib: a preset dictionary")
	}
	return 2, "", nil
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	return gzip.Members(ctx, obj, emit, gzip.Framing{Header: header, Trailer: 4, Name: func(string, string) string { return "" }})
}
