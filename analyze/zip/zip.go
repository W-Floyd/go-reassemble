// Package zip decomposes zip archives into their members' data as stored: a stored member
// is its file; a deflated one is its raw deflate stream, which a deflate analyzer can
// decompose in turn, and which two zips that compressed a file the same way share as is.
// Headers, descriptors and the central directory become the splice's residue.
package zip

import (
	"archive/zip"
	"bytes"
	"cmp"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "zip", Version: 2} // 2 lists empty files

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "members analyzed at once (ChildAsync)" }

// Relists: version 1 left out empty files.
func (Analyzer) Relists() (from, to int) { return 1, 2 }

func (Analyzer) Structure(kind string) bool { return false }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("PK\x03\x04"))
}

const (
	endLen       = 22 // the end of central directory record, less the archive's comment
	end64Len     = 56
	locator64Len = 20
	maxComment   = 1<<16 - 1
)

// Whole: the end record, at the very end, says where the central directory it follows starts,
// counted from the first byte. An archive with anything before it is not said to be whole.
func (Analyzer) Whole(r io.ReaderAt, size int64) bool {
	tail := make([]byte, min(size, endLen+maxComment+locator64Len+end64Len))
	base := size - int64(len(tail))
	if n, _ := r.ReadAt(tail, base); n < len(tail) {
		return false
	}
	at := len(tail) - endLen
	for ; at >= 0; at-- {
		if bytes.HasPrefix(tail[at:], []byte("PK\x05\x06")) && at+endLen+int(le16(tail[at+20:])) == len(tail) {
			break
		}
	}
	if at < 0 {
		return false
	}
	e := tail[at:]
	if le16(e[4:]) != 0 && le16(e[4:]) != 1<<16-1 { // one of several disks
		return false
	}
	n, dirLen, dir, end := uint64(le16(e[10:])), uint64(le32(e[12:])), uint64(le32(e[16:])), base+int64(at)
	if at >= locator64Len && bytes.HasPrefix(tail[at-locator64Len:], []byte("PK\x06\x07")) {
		at64 := at - locator64Len - end64Len
		if at64 < 0 || !bytes.HasPrefix(tail[at64:], []byte("PK\x06\x06")) {
			return false
		}
		e, le := tail[at64:], binary.LittleEndian
		n, dirLen, dir, end = le.Uint64(e[32:]), le.Uint64(e[40:]), le.Uint64(e[48:]), base+int64(at64)
	}
	return n > 0 && dir <= uint64(end) && dirLen == uint64(end)-dir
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
	ms, empty, err := members(z, obj, obj.Size())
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
	for _, e := range empty {
		b.Empty(e.Path, e.Mode)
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

// members lists the members with data that the central directory places in the archive z reads
// from r, in order, and its empty files, in the directory's. Of overlapping members the first
// is kept; the overlap is left to the residue.
func members(z *zip.Reader, r io.ReaderAt, size int64) ([]member, []reassemble.Entry, error) {
	var ms []member
	var empty []reassemble.Entry
	for _, f := range z.File {
		off, err := f.DataOffset()
		if err != nil {
			return nil, nil, err
		}
		e := reassemble.Entry{Path: f.Name, Kind: Kind(f), Mode: strconv.FormatUint(uint64(f.Mode()), 8)}
		n := int64(f.CompressedSize64)
		if n == 0 && f.UncompressedSize64 == 0 && f.Mode().IsRegular() && !strings.HasSuffix(f.Name, "/") {
			empty = append(empty, e)
		}
		if n <= 0 || n > size-off {
			continue
		}
		if e.Kind == MethodKind(zip.Deflate) && f.UncompressedSize64 == 0 && f.Mode().IsRegular() && !strings.HasSuffix(f.Name, "/") {
			if e.Empty, err = inflatesToNothing(r, off, n); err != nil {
				return nil, nil, err
			}
		}
		ms = append(ms, member{f, off, n, e})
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
	if len(kept) == 0 && len(empty) == 0 {
		return nil, nil, errors.New("no files")
	}
	return kept, empty, nil
}

// inflatesToNothing reports whether the n bytes at off are a deflate stream of no bytes: the
// size a zip declares may be false. One over RelistReads bytes, which no encoder writes, is
// not looked at.
func inflatesToNothing(r io.ReaderAt, off, n int64) (bool, error) {
	if n > reassemble.RelistReads {
		return false, nil
	}
	b := make([]byte, n)
	if k, err := r.ReadAt(b, off); int64(k) < n {
		return false, err
	}
	k, err := io.ReadFull(flate.NewReader(bytes.NewReader(b)), make([]byte, 1))
	return k == 0 && err == io.EOF, nil
}
