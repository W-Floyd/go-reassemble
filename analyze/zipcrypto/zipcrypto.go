// Package zipcrypto lets the archive store a password-protected zip member in decomposed
// form and rebuild it byte-for-byte, when the member's own password is available. These
// members use zip's traditional PKWARE scheme (the zip analyzer's "zipcrypto-…" kinds);
// the recipe is a zipcrypto@1 over the member's data as stored.
//
// An archive supplies its own password: a maintainer's secrets directory may list
// known ones, and some vendors derive theirs from the build date, so a member may be
// locked with a yymmdd. The analyzer pairs a member with the right password by trying the
// listed ones, then the dates; the header's check byte sets aside all but about 1 in 256,
// and the remainder must decompress to the member's recorded size and CRC-32.
//
// The password is kept in the recipe, so a later rebuild needs no secrets directory. A
// rebuild on its own cannot confirm a password, since re-encrypting any decryption returns
// the same bytes; the recorded CRC-32 is what confirms the match.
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
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	zipana "github.com/W-Floyd/go-reassemble/analyze/zip"
	"github.com/W-Floyd/go-reassemble/ops/zipcrypto"
)

var ID = reassemble.OpID{Name: "zipcrypto", Version: 1}

// PasswordNote is the store-note namespace the analyzer remembers opened passwords under
// and recalls them from. A consumer whose analyzer derives a password from decomposed data
// feeds it back for analysis with emit.Remember(zipcrypto.PasswordNote, pw); a recalled
// password is tried like a listed one and counts toward the fingerprint.
const PasswordNote = "zipcrypto.password"

type Analyzer struct {
	// Passwords are tried before the dates.
	Passwords []string
	// Search, when set, looks through a bounded space of passwords once the lists and dates
	// fail, for a package whose password is not on hand but is short enough to recover. Off by default.
	Search *Search
	// Recalled is the passwords found on earlier objects, as of the run's start: a snapshot
	// for Fingerprint, set by Refresh. Analyze reads the live set through the emitter.
	Recalled []string
	// Known reports whether bytes are a format some analyzer reads by its structure: for a
	// stored member, a date must give one before the whole member is decrypted to check its
	// CRC.
	Known func(head []byte, size int64) bool
	// Noise reports whether some analyzer would take bytes for ciphertext
	// (reassemble.NoiseSniffer). A wrong date's output passes too, about 1 in 128 dates, so
	// those a stored member's head leaves only Noise for are checked together, in one read.
	Noise func(head []byte, size int64) bool
	// KnownBy is what Known and Noise consult, for Consulted.
	KnownBy func() []reassemble.Analyzer

	since *since // set by Since
}

// New is an Analyzer with passwords that asks reg's other analyzers what they recognize.
func New(reg *reassemble.Registry, passwords []string) Analyzer {
	others := func() []reassemble.Analyzer {
		return slices.DeleteFunc(reg.ByteAnalyzers(), func(a reassemble.Analyzer) bool { return a.ID().Name == ID.Name })
	}
	sniffs := func(noise bool) func(head []byte, size int64) bool {
		return func(head []byte, size int64) bool {
			return slices.ContainsFunc(others(), func(a reassemble.Analyzer) bool {
				_, n := a.(reassemble.NoiseSniffer)
				return n == noise && a.Sniff(head, size, reassemble.Hint{})
			})
		}
	}
	return Analyzer{
		Passwords: passwords,
		Known:     sniffs(false),
		Noise:     sniffs(true),
		// Noise's analyzers too: with Known's, they decide which members a date opens.
		KnownBy: others,
	}
}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "password search on every core" }

// Refresh snapshots the passwords found on earlier objects, so adding one busts the cache
// for members left opaque before it was known.
func (a Analyzer) Refresh(nr reassemble.NoteReader) reassemble.Analyzer {
	a.Recalled, _ = nr.Note(PasswordNote)
	return a
}

// Fingerprint changes with the passwords and the reach of the search: either can open a
// member that stayed opaque before, so a change re-tries it on rescan.
func (a Analyzer) Fingerprint() string { return a.fingerprint(nil) }

// FormerFingerprint is Fingerprint with the analyzers consulted folded in, of members of
// every method.
func (a Analyzer) FormerFingerprint(names []string) string {
	return a.fingerprint([]string{strings.Join(names, " ")})
}

func (a Analyzer) fingerprint(more []string) string {
	h := sha256.New()
	for _, p := range a.Passwords {
		fmt.Fprintf(h, "%q\n", p)
	}
	recalled := slices.Clone(a.Recalled)
	slices.Sort(recalled)
	for _, p := range recalled {
		fmt.Fprintf(h, "found %q\n", p)
	}
	fmt.Fprintf(h, "search %+v\n", a.Search)
	for _, l := range more {
		fmt.Fprintln(h, l)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func (a Analyzer) Consulted() []reassemble.Analyzer {
	if a.KnownBy == nil {
		return nil
	}
	return a.KnownBy()
}

// Consults is of stored members alone: a deflated one's date is proven by inflating.
func (a Analyzer) Consults(kind string) bool {
	if a.KnownBy == nil || !strings.HasPrefix(kind, "zipcrypto-0-") {
		return false
	}
	_, ok := zipana.ParseEncrypted(kind)
	return ok
}

// Since looks again only at the heads the dates give, for what an analyzer registered since
// knows: those others took were read whole, for a CRC that did not match. One that sniffs
// noise takes heads of any date, so all are due again.
func (a Analyzer) Since(before []string) (reassemble.Analyzer, bool) {
	var had, added []reassemble.Analyzer
	for _, an := range a.Consulted() {
		if slices.Contains(before, reassemble.SniffKey(an)) {
			had = append(had, an)
		} else if _, noise := an.(reassemble.NoiseSniffer); noise {
			return nil, false
		} else {
			added = append(added, an)
		}
	}
	a.since = &since{had: sniffedBy(had), added: sniffedBy(added)}
	return a, true
}

// since is what a member left opaque before was and was not held to.
type since struct {
	had, added func(head []byte, size int64) bool
}

func sniffedBy(ans []reassemble.Analyzer) func([]byte, int64) bool {
	return func(head []byte, size int64) bool {
		return slices.ContainsFunc(ans, func(an reassemble.Analyzer) bool { return an.Sniff(head, size, reassemble.Hint{}) })
	}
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
	accept := func(pw string) (*reassemble.Proposal, error) {
		// Keep the password for other members: a package tends to lock them all alike, so one
		// opened member saves re-deriving the rest. Stored, not written to any secrets file.
		if err := emit.Remember(PasswordNote, pw); err != nil {
			return nil, err
		}
		k := zipcrypto.NewKeys([]byte(pw))
		hdr := slices.Clone(enc)
		k.Decrypt(hdr)
		in, err := emit.Child(data(k), reassemble.Hint{Path: hint.Path, Kind: zipana.MethodKind(e.Method), Synthetic: e.Method != 0})
		if err != nil {
			return nil, err
		}
		return &reassemble.Proposal{
			Op:     zipcrypto.ID,
			Params: zipcrypto.Params{Password: pw, Header: hex.EncodeToString(hdr)},
			Inputs: []reassemble.InputSpec{in},
		}, nil
	}

	// Passwords opened for earlier members, then the listed ones and the dates, then (with
	// the search on) the cheap digit-sequence and name candidates, each confirmed by the
	// member's CRC. gated is where the inferred candidates begin: a stored one must first
	// decrypt to a format an analyzer recognizes before its whole plaintext is read for the
	// CRC. The recalled and listed passwords, known to open something, are not gated.
	recalled, err := emit.Recall(PasswordNote)
	if err != nil {
		return nil, err
	}
	passwords := slices.Concat(recalled, a.Passwords)
	if a.since != nil { // only what was remembered since the run began is new
		passwords = slices.DeleteFunc(passwords, func(pw string) bool { return slices.Contains(a.Recalled, pw) || slices.Contains(a.Passwords, pw) })
	}
	candidates := slices.Concat(passwords, dates)
	gated := len(passwords)
	if a.Search != nil {
		candidates = append(candidates, numericSequences(a.Search.NumericMaxLen)...)
		candidates = append(candidates, nameCandidates(hint.Path)...)
	}
	var noisy []string // stored members' candidates whose heads look like ciphertext
	var noisyKeys []zipcrypto.Keys
	for i, pw := range candidates {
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
		if e.Method == 0 && i >= gated {
			head := make([]byte, min(e.Size, headSize))
			n, _ := io.ReadFull(data(k), head)
			switch head, size := head[:n], int64(e.Size); {
			case a.since != nil && (a.since.had(head, size) || !a.since.added(head, size)):
				continue
			case a.since != nil:
			case a.Known != nil && a.Known(head, size):
			case a.Noise != nil && a.Noise(head, size):
				noisy, noisyKeys = append(noisy, pw), append(noisyKeys, k)
				continue
			default:
				continue
			}
		}
		ok, err := opens(data(k), e)
		if err != nil {
			return nil, err
		}
		if ok {
			return accept(pw)
		}
	}
	if len(noisy) > 0 {
		i, err := opensAny(ctx, io.NewSectionReader(obj, zipcrypto.HeaderLen, obj.Size()-zipcrypto.HeaderLen), e, noisyKeys)
		if err != nil {
			return nil, err
		}
		if i >= 0 {
			return accept(noisy[i])
		}
	}

	if a.since == nil && a.Search != nil && (a.Search.MaxSize == 0 || obj.Size() <= a.Search.MaxSize) {
		body := make([]byte, obj.Size())
		if _, err := obj.ReadAt(body, 0); err != nil && err != io.EOF {
			return nil, err
		}
		verify := func(pw string) bool { return tryBytes(body, e, checks, pw) }
		general, numeric := a.Search.lens(e.Method)
		for _, s := range []struct {
			charset string
			maxLen  int
		}{{numericCharset, numeric}, {a.Search.Charset, general}} {
			if pw, ok := search(ctx, s.charset, s.maxLen, verify); ok {
				return accept(pw)
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return nil, errors.New("no password opens it")
}

// tryBytes reports whether pw opens the member whose encrypted bytes (header included) are
// enc: a header-check survivor whose decrypted plaintext has e's size and CRC-32. It copies
// what it needs, so it is safe to call concurrently.
func tryBytes(enc []byte, e zipana.Encrypted, checks []byte, pw string) bool {
	k := zipcrypto.NewKeys([]byte(pw))
	hdr := make([]byte, zipcrypto.HeaderLen)
	copy(hdr, enc)
	k.Decrypt(hdr)
	if hdr[zipcrypto.HeaderLen-1] != checks[0] && hdr[zipcrypto.HeaderLen-1] != checks[1] {
		return false
	}
	body := make([]byte, len(enc)-zipcrypto.HeaderLen)
	copy(body, enc[zipcrypto.HeaderLen:])
	k.Decrypt(body)
	ok, _ := opens(bytes.NewReader(body), e)
	return ok
}

const headSize = 64 << 10

// opensAny returns which of keys, each past the header, decrypts the stored member r to e's
// size and CRC-32, or -1: one read of r, each chunk decrypted with every key, on every core.
func opensAny(ctx context.Context, r io.Reader, e zipana.Encrypted, keys []zipcrypto.Keys) (int, error) {
	keys = slices.Clone(keys)
	crcs := make([]uint32, len(keys))
	// Each worker takes a run of keys and decrypts every chunk with them into its own buffers.
	workers := min(runtime.GOMAXPROCS(0), len(keys))
	per := (len(keys) + workers - 1) / workers
	const chunkSize = 64 << 10
	scratch := make([][]byte, len(keys))
	for j := range scratch {
		scratch[j] = make([]byte, chunkSize)
	}
	buf := make([]byte, chunkSize)
	var n uint64
	for {
		if err := ctx.Err(); err != nil {
			return -1, err
		}
		m, err := io.ReadFull(r, buf)
		if m > 0 {
			chunk := buf[:m]
			var wg sync.WaitGroup
			for lo := 0; lo < len(keys); lo += per {
				hi := min(lo+per, len(keys))
				wg.Go(func() {
					zipcrypto.DecryptEach(keys[lo:hi], chunk, scratch[lo:hi])
					for j := lo; j < hi; j++ {
						crcs[j] = crc32.Update(crcs[j], crc32.IEEETable, scratch[j][:m])
					}
				})
			}
			wg.Wait()
			n += uint64(m)
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return -1, err
		}
	}
	if n != e.Size {
		return -1, nil
	}
	return slices.Index(crcs, e.CRC32), nil
}

// opens reports whether r decompresses to e's size and CRC-32. A stream from the wrong
// password rarely inflates at all, and rarely to the recorded length; one that keeps going
// past the size is stopped there.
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
