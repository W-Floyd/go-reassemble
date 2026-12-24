// Package tagrec decomposes update files made of tagged records (a start record, then records
// of Key=Value; tags, most followed by one of data) into the files and raw images they carry,
// each its data records in order, as a splice@1 of their ranges and the records' headers and
// tags.
package tagrec

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "tagrec", Version: 1}

const (
	start     = "\x01\x01\x00\x01\x00\x00\x00\x01\x00\x01" // the first record, whole
	headerLen = 9

	tagsRecord = 2
	dataRecord = 4

	// maxTags bounds the body of a tags record: they are of a few hundred bytes.
	maxTags = 64 << 10
	// maxLiteral bounds the headers and tags, which are held in memory.
	maxLiteral = 256 << 20
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "files analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	b, ok := bytes.CutPrefix(head, []byte(start))
	if !ok || len(b) < headerLen {
		return false
	}
	h := parseHeader(b)
	b = b[headerLen:]
	if h.kind != tagsRecord || h.n > maxTags || h.n > size-int64(len(start)+headerLen) || h.n > int64(len(b)) {
		return false
	}
	_, err := parseTags(b[:h.n])
	return err == nil
}

type header struct {
	kind byte
	id   uint16
	n    int64 // of the body
	data uint16
}

func parseHeader(b []byte) header {
	le := binary.LittleEndian
	return header{b[0], le.Uint16(b[1:]), int64(le.Uint32(b[3:])), le.Uint16(b[7:])}
}

func parseTags(b []byte) (map[string]string, error) {
	if i := bytes.IndexFunc(b, func(r rune) bool { return r < ' ' || r == 0x7f }); i >= 0 {
		return nil, fmt.Errorf("tags with a byte %#02x", b[i])
	}
	s, ok := strings.CutSuffix(string(b), ";")
	if !ok {
		return nil, errors.New("tags that do not end")
	}
	tags := map[string]string{}
	for kv := range strings.SplitSeq(s, ";") {
		k, v, ok := strings.Cut(kv, "=")
		if _, twice := tags[k]; !ok || k == "" || twice {
			return nil, fmt.Errorf("a tag %q", kv)
		}
		tags[k] = v
	}
	return tags, nil
}

// file is what one data record holds, or several that say they are appended.
type file struct {
	path   string // as its tags have it
	name   string // unique
	pieces []reassemble.Piece
	size   int64
}

// parse reads every record of an update file. Its files' pieces are in the order of the file.
func parse(ctx context.Context, obj io.ReaderAt, size int64) ([]*file, error) {
	var files []*file
	names := map[string]bool{}
	pos, literal := int64(len(start)), int64(len(start))
	next := func(kind byte) (h header, err error) {
		if err := ctx.Err(); err != nil {
			return h, err
		}
		var b [headerLen]byte
		if n, err := obj.ReadAt(b[:min(headerLen, size-pos)], pos); n < headerLen {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return h, err
		}
		h = parseHeader(b[:])
		switch {
		case h.kind != kind:
			return h, fmt.Errorf("a record of type %d at %d, not %d", h.kind, pos, kind)
		case h.n > size-pos-headerLen:
			return h, fmt.Errorf("the record at %d runs past the end", pos)
		}
		pos += headerLen
		literal += headerLen
		return h, nil
	}
	for pos < size {
		at := pos
		h, err := next(tagsRecord)
		if err != nil {
			return nil, err
		}
		if literal += h.n; h.n > maxTags || h.data > 1 || literal > maxLiteral {
			return nil, fmt.Errorf("the tags at %d: %d bytes, %d data records, %d bytes of tags so far", at, h.n, h.data, literal)
		}
		b := make([]byte, h.n)
		if n, err := obj.ReadAt(b, pos); n < len(b) {
			return nil, err
		}
		pos += h.n
		tags, err := parseTags(b)
		if err != nil {
			return nil, fmt.Errorf("the record at %d: %w", at, err)
		}
		if h.data == 0 {
			continue
		}
		d, err := next(dataRecord)
		if err != nil {
			return nil, err
		}
		if d.id != h.id {
			return nil, fmt.Errorf("the tags at %d are of record %d, the data of %d", at, h.id, d.id)
		}
		p := tags["TargetPath"] + tags["Name"]
		var f *file
		if tags["Append"] == "On" {
			if len(files) == 0 || files[len(files)-1].path != p {
				return nil, fmt.Errorf("the record at %d continues %q, which is not before it", at, p)
			}
			f = files[len(files)-1]
		} else {
			f = &file{path: p}
			if f.name, err = unique(names, p, tags["Tag"]); err != nil {
				return nil, fmt.Errorf("the record at %d: %w", at, err)
			}
			files = append(files, f)
		}
		f.pieces = append(f.pieces, reassemble.Piece{Off: pos, Len: d.n})
		f.size += d.n
		pos += d.n
	}
	return files, nil
}

// unique is p as the path of an entry, or tag if it has none, numbered if it is taken: images
// for several variants of a device have one name.
func unique(taken map[string]bool, p, tag string) (string, error) {
	if slices.Contains(strings.Split(p, "/"), "..") {
		return "", fmt.Errorf("a file named %q", p)
	}
	p = strings.TrimPrefix(path.Clean("/"+p), "/")
	if p == "" {
		if p = strings.ReplaceAll(tag, "/", "_"); p == "" || p == "." || p == ".." {
			p = "data"
		}
	}
	name := p
	for i := 2; taken[name]; i++ {
		name = fmt.Sprintf("%s (%d)", p, i)
	}
	taken[name] = true
	return name, nil
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	files, err := parse(ctx, obj, size)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(files, func(f *file) bool { return f.size > 0 }) {
		return nil, errors.New("no files")
	}
	waits := make([]func() (reassemble.InputSpec, error), len(files))
	for i, f := range files {
		if f.size > 0 {
			waits[i] = emit.ChildAsync(io.NewSectionReader(reassemble.NewPieces(obj, f.pieces), 0, f.size), reassemble.Hint{Path: f.name})
		}
	}
	var b splice.Builder
	pos := int64(0)
	literal := func(to int64) error {
		p := make([]byte, to-pos)
		if n, err := obj.ReadAt(p, pos); n < len(p) {
			return err
		}
		b.Literal(p)
		return nil
	}
	for i, f := range files {
		if f.size == 0 {
			b.Empty(f.name, "")
			continue
		}
		in, err := waits[i]()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.name, err)
		}
		b.Entry(b.Input(in, 0, 0), reassemble.Entry{Path: f.name})
		off := int64(0)
		for _, p := range f.pieces {
			if err := literal(p.Off); err != nil {
				return nil, err
			}
			b.Input(in, off, p.Len)
			off += p.Len
			pos = p.Off + p.Len
		}
	}
	if err := literal(size); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}
