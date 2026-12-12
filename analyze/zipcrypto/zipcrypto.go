// Package zipcrypto opens zip members encrypted with the traditional PKWARE cipher (the
// zip analyzer's "zipcrypto-…" kinds), as a zipcrypto@1 of their data as stored.
//
// Passwords come from a secrets directory's password lists, then from a vendor's scheme: a
// package's locked.zip is locked with its build date as yymmdd, so every date from
// 2000 to 2099 is tried. The header's check byte rules out all but 1 in 256 of those, and
// the rest must decompress to the member's size and CRC-32.
//
// Rebuilding cannot tell a right password from a wrong one: decrypting with any password
// and encrypting again gives back the same bytes. The CRC is the proof.
package zipcrypto

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	zipana "github.com/W-Floyd/go-reassemble/analyze/zip"
	"github.com/W-Floyd/go-reassemble/ops/zipcrypto"
)

var ID = reassemble.OpID{Name: "zipcrypto", Version: 1}

type Analyzer struct {
	// Passwords are tried before the dates.
	Passwords []string
	// Known reports whether bytes are a format some analyzer reads: for a stored member, a
	// date must give one before the whole member is decrypted to check its CRC.
	Known func(head []byte, size int64) bool
	// KnownBy names what Known consults, for Fingerprint.
	KnownBy func() []string
}

// New is an Analyzer with passwords that asks reg's other analyzers what they recognize.
func New(reg *reassemble.Registry, passwords []string) Analyzer {
	others := func() []reassemble.Analyzer {
		return slices.DeleteFunc(reg.Analyzers(), func(a reassemble.Analyzer) bool { return a.ID().Name == ID.Name })
	}
	return Analyzer{
		Passwords: passwords,
		Known: func(head []byte, size int64) bool {
			return slices.ContainsFunc(others(), func(a reassemble.Analyzer) bool { return a.Sniff(head, size, reassemble.Hint{}) })
		},
		KnownBy: func() []string {
			var ids []string
			for _, a := range others() {
				ids = append(ids, a.ID().String())
			}
			return ids
		},
	}
}

func (Analyzer) ID() reassemble.OpID { return ID }

// Fingerprint changes with the passwords, and with the analyzers that prove a stored
// member's date.
func (a Analyzer) Fingerprint() string {
	h := sha256.New()
	for _, p := range a.Passwords {
		fmt.Fprintf(h, "%q\n", p)
	}
	if a.KnownBy != nil {
		ids := a.KnownBy()
		slices.Sort(ids)
		fmt.Fprintln(h, strings.Join(ids, " "))
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func (Analyzer) Sniff(_ []byte, size int64, hint reassemble.Hint) bool {
	e, ok := zipana.ParseEncrypted(hint.Kind)
	return ok && size >= zipcrypto.HeaderLen && (e.Method == 0 || e.Method == 8)
}

// dates are every yymmdd from 2000 to 2099.
var dates = func() []string {
	var out []string
	for d := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC); d.Year() < 2100; d = d.AddDate(0, 0, 1) {
		out = append(out, d.Format("060102"))
	}
	return out
}()

func (a Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	hint := obj.Hint()
	e, _ := zipana.ParseEncrypted(hint.Kind)
	enc := make([]byte, zipcrypto.HeaderLen)
	if _, err := obj.ReadAt(enc, 0); err != nil {
		return nil, err
	}
	checks := []byte{byte(e.CRC32 >> 24), byte(e.Time >> 8)}
	data := func(k zipcrypto.Keys) io.Reader {
		return &decrypter{bufio.NewReaderSize(io.NewSectionReader(obj, zipcrypto.HeaderLen, obj.Size()-zipcrypto.HeaderLen), 64<<10), k}
	}
	for i, pw := range slices.Concat(a.Passwords, dates) {
		if i%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		k := zipcrypto.NewKeys([]byte(pw))
		hdr := slices.Clone(enc)
		k.Decrypt(hdr)
		if !slices.Contains(checks, hdr[zipcrypto.HeaderLen-1]) {
			continue
		}
		if e.Method == 0 && i >= len(a.Passwords) && !a.knownHead(data(k), e.Size) {
			continue
		}
		ok, err := opens(data(k), e)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		in, err := emit.Child(data(k), reassemble.Hint{Path: hint.Path, Kind: zipana.MethodKind(e.Method)})
		if err != nil {
			return nil, err
		}
		return &reassemble.Proposal{
			Op:     zipcrypto.ID,
			Params: zipcrypto.Params{Password: pw, Header: hex.EncodeToString(hdr)},
			Inputs: []reassemble.InputSpec{in},
		}, nil
	}
	return nil, errors.New("no password opens it")
}

const headSize = 64 << 10

func (a Analyzer) knownHead(r io.Reader, size uint64) bool {
	head := make([]byte, min(size, headSize))
	n, _ := io.ReadFull(r, head)
	return a.Known != nil && a.Known(head[:n], int64(size))
}

// opens reports whether r decompresses to e's size and CRC-32. A wrong password's stream
// is garbage that inflate mostly rejects or ends early; one that runs on past the size is
// stopped there.
func opens(r io.Reader, e zipana.Encrypted) (bool, error) {
	if e.Method == 8 {
		fr := flate.NewReader(r)
		defer fr.Close()
		r = fr
	}
	h := crc32.NewIEEE()
	n, err := io.Copy(h, io.LimitReader(r, int64(e.Size)+1))
	var ce flate.CorruptInputError
	switch {
	case errors.As(err, &ce), errors.Is(err, io.ErrUnexpectedEOF):
		return false, nil
	case err != nil:
		return false, err // reading the member, not the password
	}
	return uint64(n) == e.Size && h.Sum32() == e.CRC32, nil
}

type decrypter struct {
	r io.Reader
	k zipcrypto.Keys
}

func (d *decrypter) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	d.k.Decrypt(p[:n])
	return n, err
}

var nameWords = regexp.MustCompile(`[_.\-]+`)

// LoadPasswords reads the password lists in dir and its subdirectories: files a word of
// whose name is password(s), passwd or wordlist, one password a line. Blank lines and
// lines starting with # are skipped.
func LoadPasswords(dir string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		stem := strings.TrimSuffix(d.Name(), filepath.Ext(d.Name()))
		if !slices.ContainsFunc(nameWords.Split(strings.ToLower(stem), -1), func(w string) bool {
			return w == "password" || w == "passwords" || w == "passwd" || w == "wordlist"
		}) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for line := range bytes.Lines(b) {
			s := strings.TrimRight(string(line), "\r\n")
			if strings.TrimSpace(s) == "" || strings.HasPrefix(s, "#") || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
		return nil
	})
	return out, err
}
