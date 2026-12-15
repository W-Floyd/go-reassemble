// Package gzip decomposes gzip files (RFC 1952), every member, into a splice@1 of their
// headers and trailers and each member's raw deflate stream, which the deflate analyzer
// decomposes in turn.
package gzip

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"sync/atomic"

	"github.com/klauspost/compress/flate"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/internal/rapidgzip"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "gzip", Version: 1}

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= 18 && bytes.HasPrefix(head, []byte{0x1f, 0x8b, 8})
}

// header returns the length of the member header at the start of b, and its file name.
func header(b []byte) (int, string, error) {
	if len(b) < 10 || b[0] != 0x1f || b[1] != 0x8b || b[2] != 8 {
		return 0, "", errors.New("bad header")
	}
	flg, n, name := b[3], 10, ""
	if flg&0xe0 != 0 {
		return 0, "", errors.New("reserved flags set")
	}
	if flg&4 != 0 { // FEXTRA
		if len(b) < n+2 {
			return 0, "", io.ErrUnexpectedEOF
		}
		n += 2 + int(binary.LittleEndian.Uint16(b[n:]))
	}
	for _, f := range []byte{8, 16} { // FNAME, FCOMMENT: zero-terminated
		if flg&f != 0 {
			if n > len(b) {
				return 0, "", io.ErrUnexpectedEOF
			}
			i := bytes.IndexByte(b[n:], 0)
			if i < 0 {
				return 0, "", io.ErrUnexpectedEOF
			}
			if f == 8 {
				name = string(b[n : n+i])
			}
			n += i + 1
		}
	}
	if flg&2 != 0 { // FHCRC
		n += 2
	}
	if n > len(b) {
		return 0, "", io.ErrUnexpectedEOF
	}
	return n, name, nil
}

// counter counts what flate consumes. flate reads through ReadByte and Read on a reader
// that has both, never ahead, so the count is where the stream ends.
type counter struct {
	r *bufio.Reader
	n int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *counter) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}

// streamLen decodes the deflate stream at off and returns its length.
func streamLen(obj reassemble.Object, off int64) (int64, error) {
	c := &counter{r: bufio.NewReaderSize(io.NewSectionReader(obj, off, obj.Size()-off), 1<<16)}
	fr := flate.NewReader(c)
	if _, err := io.Copy(io.Discard, fr); err != nil {
		return 0, err
	}
	return c.n, nil
}

// guessHolds reports whether obj's deflate stream at off is exactly n bytes, decoding it on
// every core: rapidgzip fails on any byte left after a stream (it reads them as a header
// that cannot be there) and on a stream that runs past them. A failure sends the caller to
// streamLen, which finds the length wherever it is.
func guessHolds(obj reassemble.Object, off, n int64) bool {
	r, err := rapidgzip.Open(io.NewSectionReader(obj, off, n), n, 0, 0)
	if err != nil {
		return false
	}
	defer r.Close()
	if _, err = io.Copy(io.Discard, r); err != nil {
		return false
	}
	guessesHeld.Add(1)
	return true
}

// guessesHeld counts guesses rapidgzip confirmed, for tests.
var guessesHeld atomic.Int64

// speculateAbove is the stream size from which the guess is analyzed before it is checked:
// below it the scan is quick, and a small wrong guess can be stored before it is revoked.
var speculateAbove int64 = 64 << 20

// revocable is r, failing every read once revoked is set.
type revocable struct {
	r       io.ReaderAt
	revoked *atomic.Bool
}

func (r revocable) ReadAt(p []byte, off int64) (int, error) {
	if r.revoked.Load() {
		return 0, errGuessWrong
	}
	return r.r.ReadAt(p, off)
}

var errGuessWrong = errors.New("gzip: the member's stream is not where it was guessed")

// innerName is what the member decompresses to, for the hint: its FNAME, or the gzip's own
// name without the extension.
func innerName(fname, outer string) string {
	if fname != "" {
		return fname
	}
	base := path.Base(outer)
	switch {
	case strings.HasSuffix(base, ".tgz"):
		return strings.TrimSuffix(base, ".tgz") + ".tar"
	case strings.HasSuffix(base, ".gz"):
		return strings.TrimSuffix(base, ".gz")
	}
	return ""
}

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
	head := make([]byte, 64<<10)
	for off := int64(0); off < size; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, _ := obj.ReadAt(head, off)
		h, fname, err := header(head[:n])
		if err != nil {
			if off == 0 {
				return nil, err
			}
			break // trailing bytes that are not another member go in the residue
		}
		start := off + int64(h)
		hint := reassemble.Hint{Path: innerName(fname, obj.Hint().Path), Kind: deflate.Kind, Synthetic: true}
		// Most gzips are one member ending at the file's end. Its stream is guessed to be all
		// but the trailer and analyzed while the guess is checked, which takes a full inflate
		// (rapidgzip's, on every core: on one, the 18.5 GB map tar.gz's took as long as its
		// analysis did once that was parallel); a wrong guess is analyzed again, the first
		// left for GC.
		var guess func() (reassemble.InputSpec, error)
		var wrong atomic.Bool
		guessLen := size - 8 - start
		type scan struct {
			n   int64
			err error
		}
		scanned := make(chan scan, 1)
		speculate := off == 0 && guessLen >= speculateAbove
		go func() { // first: ChildAsync runs the child itself when no slot is free
			// The guess, checked on every core; any other length found on one, as before.
			if speculate && guessHolds(obj, start, guessLen) {
				scanned <- scan{guessLen, nil}
				return
			}
			n, err := streamLen(obj, start)
			wrong.Store(err != nil || n != guessLen) // its reads fail from here: nothing of it is stored
			scanned <- scan{n, err}
		}()
		if speculate {
			guess = emit.ChildAsync(io.NewSectionReader(revocable{obj, &wrong}, start, guessLen), hint)
		}
		sc := <-scanned
		sl, err := sc.n, sc.err
		if err != nil {
			return nil, fmt.Errorf("member at %d: %w", off, err)
		}
		if start+sl+8 > size {
			return nil, fmt.Errorf("member at %d has no trailer", off)
		}
		if err := literal(start); err != nil {
			return nil, err
		}
		in := guess
		if in == nil || sl != guessLen {
			in = emit.ChildAsync(io.NewSectionReader(obj, start, sl), hint)
		}
		b.Entry(b.Pending(in, sl), reassemble.Entry{Path: hint.Path, Kind: hint.Kind})
		done = start + sl
		off = done + 8
		for off < size { // zero padding some tools append
			var z [1]byte
			if _, err := obj.ReadAt(z[:], off); err != nil || z[0] != 0 {
				break
			}
			off++
		}
	}
	if err := literal(size); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}
