// Package zip decomposes zip archives into their members' data as stored: a stored member
// is its file; a deflated one is its raw deflate stream, which a deflate analyzer can
// decompose in turn, and which two zips that compressed a file the same way share as is.
// Headers, descriptors and the central directory become the splice's residue.
package zip

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"slices"
	"strconv"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "zip", Version: 1}

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("PK\x03\x04"))
}

// Kind names what a member's data is, for the analyzers that may decompose it.
func Kind(f *zip.File) string {
	switch {
	case f.Flags&1 != 0:
		return "zip-encrypted"
	case f.Method == zip.Store:
		return ""
	case f.Method == zip.Deflate:
		return "deflate"
	default:
		return "zip-method-" + strconv.Itoa(int(f.Method))
	}
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	z, err := zip.NewReader(obj, obj.Size())
	if err != nil {
		return nil, err
	}
	type member struct {
		f        *zip.File
		off, len int64
	}
	var ms []member
	for _, f := range z.File {
		off, err := f.DataOffset()
		if err != nil {
			return nil, err
		}
		n := int64(f.CompressedSize64)
		if n <= 0 || n > obj.Size()-off {
			continue
		}
		ms = append(ms, member{f, off, n})
	}
	slices.SortFunc(ms, func(a, b member) int { return cmp.Compare(a.off, b.off) })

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
	members := 0
	for _, m := range ms {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if m.off < done { // overlapping members: leave the overlap to the residue
			continue
		}
		if err := literal(m.off); err != nil {
			return nil, err
		}
		hint := reassemble.Hint{Path: m.f.Name, Kind: Kind(m.f)}
		in, err := emit.Child(io.NewSectionReader(obj, m.off, m.len), hint)
		if err != nil {
			return nil, err
		}
		b.Entry(b.Input(in, 0, m.len), reassemble.Entry{Path: hint.Path, Kind: hint.Kind, Mode: strconv.FormatUint(uint64(m.f.Mode()), 8)})
		done = m.off + m.len
		members++
	}
	if members == 0 {
		return nil, errors.New("no members with data")
	}
	if err := literal(obj.Size()); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}
