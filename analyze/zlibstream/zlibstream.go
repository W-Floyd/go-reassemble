// Package zlibstream decomposes files of zlib streams (RFC 1950) back to back, such as a
// package's parts compressed a block at a time, into a splice@1 of their headers and Adler-32
// trailers and each stream's raw deflate stream, which the deflate analyzer decomposes in
// turn.
package zlibstream

import (
	"context"
	"errors"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/analyze/gzip"
)

// The name is not zlib's: zlib@1 is the op that compresses a stream again.
var ID = reassemble.OpID{Name: "zlib-stream", Version: 1}

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "streams analyzed at once (ChildAsync)" }

// Sniff takes a zlib header: deflate (CM 8) with a window of at most 32 KiB, its check bits
// right, and no preset dictionary, which a stream could not be inflated without. One file in
// 31 starting with a byte of CM 8 passes; Analyze inflates it to be sure.
// A raw deflate stream, known as one, can start with bytes that pass for a header.
func (Analyzer) Sniff(head []byte, size int64, hint reassemble.Hint) bool {
	_, _, err := header(head)
	return size >= 2+2+4 && err == nil && hint.Kind != deflate.Kind // the shortest stream is 2 bytes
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
