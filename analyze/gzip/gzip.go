// Package gzip decomposes gzip files (RFC 1952), every member, into a splice@1 of their
// headers and trailers and each member's raw deflate stream, which the deflate analyzer
// decomposes in turn.
package gzip

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"sync/atomic"

	rgz "github.com/W-Floyd/go-rapidgzip"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "gzip", Version: 1}

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "members analyzed at once (ChildAsync)" }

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

// streamLen decodes the deflate stream at off on every core and returns its length.
func streamLen(obj reassemble.Object, off int64) (int64, error) {
	scans.Add(1)
	n := obj.Size() - off
	r, err := rgz.NewRawReaderAt(io.NewSectionReader(obj, off, n), n)
	if err != nil {
		return 0, err
	}
	defer r.Close()
	if _, err := io.Copy(io.Discard, r); err != nil {
		return 0, err
	}
	end, ok := r.StreamEnd()
	if !ok {
		return 0, errors.New("gzip: the stream's end is unknown")
	}
	return (end + 7) / 8, nil
}

// Counts, for tests: guesses confirmed, and streams scanned for their length.
var guessesHeld, scans atomic.Int64

// guessEnd is the length of the guessed stream, from guess's own analysis if it reported
// one through ends, or else -1 once guess is done.
func guessEnd(guess func() (reassemble.InputSpec, error), ends <-chan int64) int64 {
	done := make(chan struct{})
	go func() {
		guess() // waited for again by the splice, or left for the emitter to cancel
		close(done)
	}()
	select {
	case n := <-ends:
		return n
	case <-done:
		select {
		case n := <-ends:
			return n
		default:
			return -1
		}
	}
}

// speculateAbove is the stream size from which the guess is analyzed rather than scanned
// for first: below it the scan is quick, and a small wrong guess can be stored before it is
// revoked.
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
	return Members(ctx, obj, emit, Framing{Header: header, Trailer: 8, Padded: true, Name: innerName, OneFile: true})
}

// Framing is a format of members each wrapping a raw deflate stream: gzip's, or zlib's.
type Framing struct {
	// Header returns the length of the member header at the start of b, and the name it
	// gives what the member decompresses to, if any.
	Header func(b []byte) (int, string, error)
	// Trailer is the bytes after each member's stream.
	Trailer int64
	// Padded: zero bytes between members are skipped, as some gzip tools append them.
	Padded bool
	// Name is what a member decompresses to, from its header's name and the file's.
	Name func(fname, outer string) string
	// OneFile: several members decode, end to end, to one file (RFC 1952 2.2), each alone a part
	// of it. Of zlib streams back to back nothing says so: they may be blocks of anything.
	OneFile bool
}

// Members decomposes obj, members of f back to back, into a splice@1 of their headers and
// trailers and each member's raw deflate stream, which the deflate analyzer decomposes in
// turn. Bytes after the last member are kept as they are.
func Members(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter, f Framing) (*reassemble.Proposal, error) {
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
	group := reassemble.NewGroup()
	h, fname, err := 0, "", error(nil)
	read := func(off int64) {
		n, _ := obj.ReadAt(head, off)
		h, fname, err = f.Header(head[:n])
	}
	read(0)
	for off := int64(0); off < size; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err != nil {
			if off == 0 {
				return nil, err
			}
			break // trailing bytes that are not another member go in the residue
		}
		start := off + int64(h)
		hint := reassemble.Hint{Path: f.Name(fname, obj.Hint().Path), Kind: deflate.Kind, Synthetic: true, Group: group}
		// Most gzips are one member ending at the file's end. Its stream is guessed to be all
		// but the trailer and analyzed at once; the deflate analyzer's own inflate reports
		// where it ends, which a second inflate of an 18.5 GB map tar.gz's stream would take
		// every core from the analysis to find. A wrong guess is analyzed again, the first
		// left for GC; one never reported (stored already, or failed first) is scanned for.
		var guess func() (reassemble.InputSpec, error)
		var wrong atomic.Bool
		guessLen := size - f.Trailer - start
		sl := int64(-1)
		if off == 0 && guessLen >= speculateAbove {
			ends := make(chan int64, 1)
			ghint := hint
			ghint.End = func(n int64) {
				select {
				case ends <- n:
				default:
				}
			}
			guess = emit.ChildAsync(io.NewSectionReader(revocable{obj, &wrong}, start, guessLen), ghint)
			sl = guessEnd(guess, ends)
		}
		if sl < 0 {
			var err error
			if sl, err = streamLen(obj, start); err != nil {
				return nil, fmt.Errorf("member at %d: %w", off, err)
			}
		}
		if guess != nil {
			if sl == guessLen {
				guessesHeld.Add(1)
			} else {
				wrong.Store(true) // its reads fail from here: nothing of it is stored
			}
		}
		if start+sl+f.Trailer > size {
			return nil, fmt.Errorf("member at %d has no trailer", off)
		}
		if err := literal(start); err != nil {
			return nil, err
		}
		first := off == 0
		done = start + sl
		off = done + f.Trailer
		for f.Padded && off < size { // zero padding some tools append
			var z [1]byte
			if _, err := obj.ReadAt(z[:], off); err != nil || z[0] != 0 {
				break
			}
			off++
		}
		named := !first && fname != ""
		if off < size {
			read(off)
			if err == nil && first {
				named = fname != "" // files of their own, one gzip after another
			}
		}
		hint.Part = f.OneFile && !named && (!first || off < size && err == nil)
		in := guess
		if in == nil || sl != guessLen {
			in = emit.ChildAsync(io.NewSectionReader(obj, start, sl), hint)
		}
		b.Entry(b.Pending(in, sl), reassemble.Entry{Path: hint.Path, Kind: hint.Kind})
	}
	if err := literal(size); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}

// Concatenates gives the members of r's gzip, in order, and what each trailer says of its
// content; nil if what follows the last, past zero padding, starts as another member: one cut
// short in its header, or damaged there, which Members left as it does bytes of no member.
func (Analyzer) Concatenates(r *reassemble.Recipe, input func(int) (io.ReaderAt, int64, error)) (*reassemble.Concatenation, error) {
	op, err := r.OpID()
	if err != nil || op != splice.ID {
		return nil, err
	}
	segs, err := splice.Op{}.Layout(r.Params, nil, 0)
	if err != nil {
		return nil, err
	}
	member := map[int64]bool{}
	for _, e := range r.Meta.Entries {
		if e.Kind != deflate.Kind {
			return nil, nil
		}
		member[int64(e.Input)] = true
	}
	opened := map[int64]io.ReaderAt{}
	c := &reassemble.Concatenation{Name: r.Meta.Entries[0].Path}
	for i, s := range segs {
		if !member[s.Input] {
			continue
		}
		// Up to 8 bytes of trailer, the zeros after it, and 2 bytes more.
		var trailer, after []byte
	literal:
		for _, l := range segs[i+1:] {
			if member[l.Input] {
				break
			}
			buf := make([]byte, min(l.Len, 4<<10))
			for off := int64(0); off < l.Len; {
				b := buf[:min(l.Len-off, int64(len(buf)))]
				if l.Input >= 0 {
					ra := opened[l.Input]
					if ra == nil {
						if ra, _, err = input(int(l.Input)); err != nil {
							return nil, err
						}
						opened[l.Input] = ra
					}
					if n, err := ra.ReadAt(b, l.Off+off); n < len(b) {
						return nil, err
					}
				}
				off += int64(len(b))
				k := min(8-len(trailer), len(b))
				trailer = append(trailer, b[:k]...)
				if b = b[k:]; len(after) == 0 {
					b = bytes.TrimLeft(b, "\x00")
				}
				after = append(after, b[:min(2-len(after), len(b))]...)
				if len(after) == 2 {
					break literal
				}
				if l.Input < 0 && len(trailer) == 8 {
					break // zeros: no more to learn of them
				}
			}
		}
		if len(trailer) < 8 {
			return nil, fmt.Errorf("gzip: member %d has no trailer", len(c.Members))
		}
		c.Members = append(c.Members, reassemble.ConcatMember{Input: int(s.Input),
			CRC32: binary.LittleEndian.Uint32(trailer), Size: binary.LittleEndian.Uint32(trailer[4:])})
		if len(c.Members) == len(r.Meta.Entries) && len(after) > 0 && bytes.HasPrefix([]byte{0x1f, 0x8b}, after) {
			return nil, nil
		}
	}
	if len(c.Members) != len(r.Meta.Entries) {
		return nil, fmt.Errorf("gzip: %d members laid out of %d", len(c.Members), len(r.Meta.Entries))
	}
	return c, nil
}
