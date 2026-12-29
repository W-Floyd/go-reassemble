// Package sparse decomposes Android sparse images into the raw image they expand to, blocks
// they do not care about zeros, as a splice@1 of its ranges and the file's own headers; the
// raw image's analyzer decomposes it in turn.
//
// An image split to flash in parts is files that each declare all of it and hold a span: one
// becomes that span alone, not the image with most of it zeros, which would cost its whole
// size each and could be taken for a file system whose files are zeros. A rescan lays the
// spans of a container's parts out as the image (Overlay).
package sparse

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "sparse", Version: 1}

// Name is what a sparse image lists the raw one as.
const Name = "unsparsed"

const (
	magic     = 0xed26ff3a
	headerLen = 28
	chunkLen  = 12

	chunkRaw      = 0xcac1
	chunkFill     = 0xcac2
	chunkDontCare = 0xcac3
	chunkCRC      = 0xcac4

	// maxHeader bounds the header sizes a file declares, maxChunks what is kept of it.
	maxHeader = 128
	maxChunks = 1 << 20
	// maxTail bounds what may follow the last chunk.
	maxTail = 1 << 20
	// splitGap is the least a part of a split image leaves out before its span: a whole
	// super image leaves out its first 4 KiB, which are reserved.
	splitGap = 1 << 20
	maxRaw   = 64 << 30
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	if size < headerLen+chunkLen || len(head) < headerLen {
		return false
	}
	_, err := parseHeader(head)
	return err == nil
}

type header struct {
	fileHdr, chunkHdr, block int64
	chunks                   uint32
	blocks                   int64 // of the image
}

func parseHeader(b []byte) (header, error) {
	le := binary.LittleEndian
	h := header{int64(le.Uint16(b[8:])), int64(le.Uint16(b[10:])), int64(le.Uint32(b[12:])), le.Uint32(b[20:]), int64(le.Uint32(b[16:]))}
	switch {
	case le.Uint32(b) != magic || le.Uint16(b[4:]) != 1:
		return h, errors.New("not a version 1 sparse image")
	case h.fileHdr < headerLen || h.fileHdr > maxHeader || h.chunkHdr < chunkLen || h.chunkHdr > maxHeader:
		return h, fmt.Errorf("headers of %d and %d bytes", h.fileHdr, h.chunkHdr)
	case h.block == 0 || h.block%4 != 0 || h.block > 1<<26:
		return h, fmt.Errorf("blocks of %d bytes", h.block)
	case h.chunks == 0 || h.chunks > maxChunks:
		return h, fmt.Errorf("%d chunks", h.chunks)
	}
	return h, nil
}

// raw is a raw chunk: n bytes at off in the file, at out in the image.
type raw struct{ off, out, n int64 }

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	buf := make([]byte, headerLen)
	if _, err := obj.ReadAt(buf, 0); err != nil {
		return nil, err
	}
	h, err := parseHeader(buf)
	if err != nil {
		return nil, err
	}
	var raws []raw
	var pieces []reassemble.Piece
	src := &filled{obj: obj, at: map[[4]byte]int64{}}
	at, out := h.fileHdr, int64(0)
	var lead, data int64 // bytes not cared about before any other, and the end of the last cared about
	buf = make([]byte, chunkLen+4)
	for i := range h.chunks {
		if i%4096 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if at+h.chunkHdr > size {
			return nil, fmt.Errorf("chunk %d runs past the end", i)
		}
		if _, err := obj.ReadAt(buf[:chunkLen], at); err != nil && err != io.EOF {
			return nil, err
		}
		le := binary.LittleEndian
		kind, n, total := le.Uint16(buf), int64(le.Uint32(buf[4:]))*h.block, int64(le.Uint32(buf[8:]))
		body, want := at+h.chunkHdr, int64(0)
		switch kind {
		case chunkRaw:
			want = n
		case chunkFill:
			want = 4
		case chunkCRC:
			want, n = 4, 0
		case chunkDontCare:
		default:
			return nil, fmt.Errorf("chunk %d is of type %#04x", i, kind)
		}
		if total != h.chunkHdr+want || total > size-at {
			return nil, fmt.Errorf("chunk %d is %d bytes, want %d of the %d left", i, total, h.chunkHdr+want, size-at)
		}
		if out+n > maxRaw {
			return nil, fmt.Errorf("expands past %d bytes", int64(maxRaw))
		}
		switch pc := (reassemble.Piece{Off: -1, Len: n}); kind {
		case chunkRaw:
			raws = append(raws, raw{body, out, n})
			pc.Off = body
			pieces = append(pieces, pc)
		case chunkFill:
			if _, err := obj.ReadAt(buf[:4], body); err != nil && err != io.EOF {
				return nil, err
			}
			if v := [4]byte(buf[:4]); v != [4]byte{} {
				pc.Off = src.fill(v)
			}
			pieces = append(pieces, pc)
		case chunkDontCare:
			if data == 0 {
				lead += n
			}
			pieces = append(pieces, pc)
		}
		if out += n; n > 0 && kind != chunkDontCare {
			data = out
		}
		at += total
	}
	if len(raws) == 0 {
		return nil, errors.New("no data")
	}
	if size-at > maxTail {
		return nil, fmt.Errorf("%d bytes after the last chunk", size-at)
	}

	// The span of it to keep, [from, to).
	from, to := int64(0), out
	if lead >= splitGap {
		from = lead
	}
	if from > 0 || strings.Contains(strings.ToLower(path.Base(obj.Hint().Path)), "sparsechunk") {
		to = data
	}
	// A few bytes may declare many: what little an honest file holds is not worth its zeros.
	if to-from > 1<<30 && (to-from)/256 > size {
		return nil, fmt.Errorf("%d bytes expand to %d", size, to-from)
	}
	var of io.ReaderAt = obj // as it is, the child is known to hold its bytes (Pieces)
	if len(src.values) > 0 {
		of = src
	}
	in, err := emit.Child(io.NewSectionReader(reassemble.NewPieces(of, pieces), from, to-from), reassemble.Hint{Path: Name})
	if err != nil {
		return nil, err
	}

	var b splice.Builder
	done := int64(0)
	literal := func(end int64) error {
		p := make([]byte, end-done)
		if _, err := obj.ReadAt(p, done); err != nil && err != io.EOF {
			return err
		}
		b.Literal(p)
		done = end
		return nil
	}
	input := 0
	for _, r := range raws {
		if r.n == 0 {
			continue
		}
		if err := literal(r.off); err != nil {
			return nil, err
		}
		input = b.Input(in, r.out-from, r.n)
		done = r.off + r.n
	}
	if err := literal(size); err != nil {
		return nil, err
	}
	b.Entry(input, reassemble.Entry{Path: Name})
	return b.Finish(emit)
}

// filled is obj, and far past any offset of it, a span repeating each value fill was given.
type filled struct {
	obj    io.ReaderAt
	values [][4]byte
	at     map[[4]byte]int64
}

const fillSpan = 1 << 40 // over maxRaw, and any file's size

// fill is the offset of v's span: from it on, v repeated.
func (f *filled) fill(v [4]byte) int64 {
	if _, ok := f.at[v]; !ok {
		f.values = append(f.values, v)
		f.at[v] = int64(len(f.values)) * fillSpan
	}
	return f.at[v]
}

func (f *filled) ReadAt(p []byte, off int64) (int, error) {
	if off < fillSpan {
		return f.obj.ReadAt(p, off)
	}
	v := f.values[off/fillSpan-1]
	for i := range p {
		p[i] = v[(off+int64(i))%4]
	}
	return len(p), nil
}

// Overlay is of a part: its span starts where Analyze has it start.
func (Analyzer) Overlay(r io.ReaderAt, size int64, name string) (reassemble.Overlay, error) {
	var o reassemble.Overlay
	buf := make([]byte, min(size, 64<<10))
	if _, err := r.ReadAt(buf, 0); err != nil && err != io.EOF {
		return o, err
	}
	if len(buf) < headerLen {
		return o, errors.New("too short")
	}
	h, err := parseHeader(buf)
	if err != nil {
		return o, err
	}
	if o.Whole = h.blocks * h.block; o.Whole > maxRaw {
		return o, fmt.Errorf("expands past %d bytes", int64(maxRaw))
	}
	le := binary.LittleEndian
	lead := int64(0)
	for at := h.fileHdr; ; {
		if at+chunkLen > int64(len(buf)) {
			return o, errors.New("no data near its start")
		}
		c := buf[at:]
		kind, n := le.Uint16(c), int64(le.Uint32(c[4:]))
		if n > 0 && (kind == chunkRaw || kind == chunkFill) {
			break
		}
		if kind == chunkDontCare {
			if lead += n * h.block; lead > o.Whole {
				return o, errors.New("its data starts past the image's end")
			}
		}
		at += max(int64(le.Uint32(c[8:])), chunkLen)
	}
	if lead >= splitGap {
		o.At = lead
	}
	o.Name = strings.TrimSuffix(name, path.Ext(name))
	if n := len(o.Name) - len("sparsechunk"); n > 0 && strings.EqualFold(o.Name[n:], "sparsechunk") {
		if s := strings.TrimRight(o.Name[:n], "_.-"); path.Base(s) != "." && !strings.HasSuffix(s, "/") {
			o.Name = s
		}
	}
	return o, nil
}
