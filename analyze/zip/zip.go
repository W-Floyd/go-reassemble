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
	"fmt"
	"io"
	"slices"
	"strconv"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "zip", Version: 1}

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "members analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("PK\x03\x04"))
}

// Kind names what a member's data is, for the analyzers that may decompose it.
func Kind(f *zip.File) string {
	switch {
	case f.Flags&flagEncrypted != 0 && f.Flags&flagStrong == 0 && f.Method != methodAES:
		return Encrypted{f.Method, f.CRC32, f.UncompressedSize64, f.ModifiedTime}.Kind()
	case f.Flags&flagEncrypted != 0:
		return "zip-encrypted"
	default:
		return MethodKind(f.Method)
	}
}

const (
	flagEncrypted = 1 << 0
	flagStrong    = 1 << 6 // PKWARE's strong encryption
	methodAES     = 99     // WinZip's AES
)

// MethodKind names data compressed with method.
func MethodKind(method uint16) string {
	switch method {
	case zip.Store:
		return ""
	case zip.Deflate:
		return "deflate"
	default:
		return "zip-method-" + strconv.Itoa(int(method))
	}
}

// Encrypted is what opening a member under the traditional cipher needs from its headers:
// the check byte is the high byte of its CRC-32 or, with a data descriptor, of its DOS
// time (vendors have been seen to use either), and the CRC confirms a password.
type Encrypted struct {
	Method uint16
	CRC32  uint32
	Size   uint64 // uncompressed
	Time   uint16 // DOS time
}

const encryptedKind = "zipcrypto-%d-%08x-%d-%04x"

func (e Encrypted) Kind() string {
	return fmt.Sprintf(encryptedKind, e.Method, e.CRC32, e.Size, e.Time)
}

// ParseEncrypted reads a Kind of a traditionally encrypted member.
func ParseEncrypted(kind string) (Encrypted, bool) {
	var e Encrypted
	n, err := fmt.Sscanf(kind, encryptedKind, &e.Method, &e.CRC32, &e.Size, &e.Time)
	return e, err == nil && n == 4 && e.Kind() == kind
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	z, err := zip.NewReader(obj, obj.Size())
	if err != nil {
		return nil, err
	}
	ms, err := members(z, obj.Size())
	if err != nil {
		return nil, err
	}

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
	group := reassemble.NewGroup()
	for _, m := range ms {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := literal(m.off); err != nil {
			return nil, err
		}
		in := emit.ChildAsync(io.NewSectionReader(obj, m.off, m.len), reassemble.Hint{Path: m.entry.Path, Kind: m.entry.Kind, Synthetic: m.entry.Kind != "", Group: group}) // compressed: not the file
		b.Entry(b.Pending(in, m.len), m.entry)
		done = m.off + m.len
	}
	if err := literal(obj.Size()); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}

type member struct {
	f        *zip.File
	off, len int64
	entry    reassemble.Entry
}

// members lists the members with data that the central directory places in the archive, in
// order. Of overlapping members the first is kept; the overlap is left to the residue.
func members(z *zip.Reader, size int64) ([]member, error) {
	var ms []member
	for _, f := range z.File {
		off, err := f.DataOffset()
		if err != nil {
			return nil, err
		}
		n := int64(f.CompressedSize64)
		if n <= 0 || n > size-off {
			continue
		}
		ms = append(ms, member{f, off, n, reassemble.Entry{Path: f.Name, Kind: Kind(f), Mode: strconv.FormatUint(uint64(f.Mode()), 8)}})
	}
	slices.SortFunc(ms, func(a, b member) int { return cmp.Compare(a.off, b.off) })
	kept := ms[:0]
	var done int64
	for _, m := range ms {
		if m.off >= done {
			kept = append(kept, m)
			done = m.off + m.len
		}
	}
	if ms = kept; len(ms) == 0 {
		return nil, errors.New("no members with data")
	}
	return ms, nil
}
