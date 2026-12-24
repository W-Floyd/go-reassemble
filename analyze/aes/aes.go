// Package aes decrypts AES-encrypted objects with
// keys from a secrets directory, as an aes-cbc@1 of the plaintext.
//
// Rebuilding cannot tell a right key from a wrong one: decrypting with any key and
// encrypting again gives back the same ciphertext. So a key is taken only when its
// plaintext's head is structured: a format another analyzer reads, or low in entropy.
package aes

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/aescbc"
)

var ID = reassemble.OpID{Name: "aes", Version: 1}

// KeyNote and IVNote are the store-note namespaces the analyzer recalls keys and IVs from,
// each a hex string. A consumer whose analyzer carves a key out of decomposed data feeds it
// back for analysis with emit.Remember(aes.KeyNote, hex.EncodeToString(key)); a caller with
// a key in hand can store.AddNote(aes.KeyNote, []string{hex}) before opening the archive. A
// recalled key is tried like a loaded one and counts toward the fingerprint, so adding one
// re-tries objects left opaque before it was known. PairNote says which of them are Paired, each
// as Pair makes it.
const (
	KeyNote  = "aes.key"
	IVNote   = "aes.iv"
	PairNote = "aes.pair"
)

// Pair is a PairNote.
func Pair(key, iv []byte) string { return hex.EncodeToString(key) + ":" + hex.EncodeToString(iv) }

// Secret is a key, with the IV that goes with it and how the data is framed. Names are the
// files they came from, for logs; key material is never logged.
type Secret struct {
	Name, IVName string
	Key, IV      []byte
	Mode         string // "cbc" or "ecb"
	IVPrefix     bool   // cbc, the first ciphertext block being the IV
	Paired       bool   // the IV is named as the key's own: right, unless another shows itself to be
}

var nameWords = regexp.MustCompile(`[_.\-]+`)

// LoadSecrets reads the keys and IVs in dir and its subdirectories: files of hex, an IV
// (16 bytes) where a word of the file name is "iv" (iv.dat, v2_iv.txt), else a key
// (16, 24 or 32 bytes). Other files are skipped. Every key is paired with every IV, those
// named most like it first, then tried with a zero IV, as ECB, and with the IV in front.
func LoadSecrets(dir string) ([]Secret, error) {
	var keys, ivs []Secret
	err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(b) != 16 && len(b) != 24 && len(b) != 32 {
			return nil
		}
		stem := strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
		isIV := false
		for _, w := range nameWords.Split(strings.ToLower(stem), -1) {
			isIV = isIV || w == "iv"
		}
		switch {
		case isIV && len(b) == aes.BlockSize:
			ivs = append(ivs, Secret{Name: stem, IV: b})
		case !isIV:
			keys = append(keys, Secret{Name: stem, Key: b})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return framings(keys, ivs), nil
}

// framings pairs each key with every IV (those named most like it first), then with a zero
// IV, as ECB, and with the IV in front: the candidate secrets to try.
func framings(keys, ivs []Secret) []Secret {
	var out []Secret
	for _, k := range keys {
		own := 0
		for _, iv := range ivs {
			own = max(own, namedFor(k.Name, iv.Name))
		}
		byName := append([]Secret(nil), ivs...)
		sort.SliceStable(byName, func(i, j int) bool {
			return nameAffinity(k.Name, byName[i].Name) > nameAffinity(k.Name, byName[j].Name)
		})
		for _, iv := range byName {
			out = append(out, Secret{Name: k.Name, IVName: iv.Name, Key: k.Key, IV: iv.IV, Mode: "cbc", Paired: own > 0 && namedFor(k.Name, iv.Name) == own})
		}
	}
	for _, k := range keys {
		out = append(out,
			Secret{Name: k.Name, IVName: "zero", Key: k.Key, IV: make([]byte, aes.BlockSize), Mode: "cbc"},
			Secret{Name: k.Name, Key: k.Key, Mode: "ecb"},
			Secret{Name: k.Name, IVName: "prefix", Key: k.Key, Mode: "cbc", IVPrefix: true})
	}
	return out
}

// recalled builds framings from the keys and IVs remembered in the store: hex strings of a
// key (16, 24 or 32 bytes) or an IV (16 bytes). A recalled key pairs with the recalled IVs
// and with the usual fallbacks; a caller who needs a particular IV remembers it too.
func recalled(note func(string) ([]string, error)) []Secret {
	read := func(ns string, want ...int) []Secret {
		vals, _ := note(ns)
		var out []Secret
		for _, h := range vals {
			if b, err := hex.DecodeString(h); err == nil && slices.Contains(want, len(b)) {
				s := Secret{Name: "found"}
				if ns == IVNote {
					s.IVName, s.IV = "found", b
				} else {
					s.Key = b
				}
				out = append(out, s)
			}
		}
		return out
	}
	out := framings(read(KeyNote, 16, 24, 32), read(IVNote, aes.BlockSize))
	pairs, _ := note(PairNote)
	paired := map[string]bool{}
	for _, p := range pairs {
		paired[p] = true
	}
	for i := range out {
		s := &out[i]
		s.Paired = s.Mode == "cbc" && !s.IVPrefix && paired[Pair(s.Key, s.IV)]
	}
	return out
}

// namedFor is how many words name an IV as key's, 0 if it is not: those of its name but "iv", if
// key's name begins with them ("v2_iv" of "v2_image_key"). Of several such the longest is its own.
func namedFor(key, iv string) int {
	words := func(name, kind string) []string {
		return slices.DeleteFunc(nameWords.Split(strings.ToLower(name), -1), func(w string) bool { return w == kind || w == "" })
	}
	k, v := words(key, "key"), words(iv, "iv")
	if len(v) > len(k) || !slices.Equal(k[:len(v)], v) {
		return 0
	}
	return len(v)
}

// nameAffinity is how much of two file names agree, to a word boundary: a build's key and
// IV share the start of their names ("v2_image_key", "v2_iv").
func nameAffinity(a, b string) int {
	a, b = strings.ToLower(a), strings.ToLower(b)
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	for n > 0 && !strings.ContainsRune("_-.", rune(a[n-1])) {
		n--
	}
	return n
}

// headSize is how much of an object is decrypted to judge a key.
const headSize = 8192

type Analyzer struct {
	Secrets []Secret
	// Recalled is framings from keys and IVs remembered in the store, as of the run's start:
	// a snapshot for Fingerprint, set by Refresh. Analyze reads the live set.
	Recalled []Secret
	// Known reports whether bytes are a format some analyzer reads: evidence a key is right.
	Known func(head []byte, size int64) bool
	// KnownBy is what Known consults, for Consulted.
	KnownBy func() []reassemble.Analyzer
	// Confirm reports whether a plaintext whose head only Known proves (it is not structured)
	// is the format that sniffed it, through to its end: nil trusts the sniff.
	Confirm func(plain io.ReaderAt, size int64, head []byte) bool

	since *since // set by Since
}

// errUnconfirmed is a key Known took that Confirm then turned down.
var errUnconfirmed = errors.New("aes: the plaintext's format did not hold to its end")

// Refresh snapshots the keys and IVs remembered in the store, so adding one busts the cache
// for objects left opaque before it was known.
func (a Analyzer) Refresh(nr reassemble.NoteReader) reassemble.Analyzer {
	a.Recalled = recalled(nr.Note)
	return a
}

// New is an Analyzer with secrets that asks reg's other analyzers what they recognize.
func New(reg *reassemble.Registry, secrets []Secret) Analyzer {
	return Analyzer{Secrets: secrets, KnownBy: func() []reassemble.Analyzer {
		return slices.DeleteFunc(reg.ByteAnalyzers(), func(a reassemble.Analyzer) bool { return a.ID() == ID })
	}, Known: func(head []byte, size int64) bool {
		for _, a := range reg.ByteAnalyzers() {
			if a.ID() != ID && a.Sniff(head, size, reassemble.Hint{}) {
				return true
			}
		}
		return false
	}, Confirm: func(plain io.ReaderAt, size int64, head []byte) bool {
		// One that sniffs it and cannot confirm is trusted, as before there was confirming.
		for _, a := range reg.ByteAnalyzers() {
			if a.ID() == ID || !a.Sniff(head, size, reassemble.Hint{}) {
				continue
			}
			if c, ok := a.(reassemble.Confirmer); !ok || c.Confirm(plain, size) {
				return true
			}
		}
		return false
	}}
}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) SniffsNoise() {}

// Fingerprint changes with the keyring, loaded and recalled. Secrets' names are left out, so
// renaming one retries nothing.
func (a Analyzer) Fingerprint() string { return a.fingerprint(nil) }

// FormerFingerprint is Fingerprint with the analyzers consulted folded in.
func (a Analyzer) FormerFingerprint(names []string) string {
	return a.fingerprint([]string{strings.Join(names, " ")})
}

func (a Analyzer) fingerprint(more []string) string {
	h := sha256.New()
	for _, s := range slices.Concat(a.Secrets, a.Recalled) {
		fmt.Fprintln(h, s.framing())
	}
	for _, l := range more {
		fmt.Fprintln(h, l)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func (s Secret) framing() string { return fmt.Sprintf("%x %x %s %t", s.Key, s.IV, s.Mode, s.IVPrefix) }

func (a Analyzer) Consulted() []reassemble.Analyzer {
	if a.KnownBy == nil {
		return nil
	}
	return a.KnownBy()
}

func (a Analyzer) Consults(string) bool { return a.KnownBy != nil }

// Since holds the keys tried before only to what analyzers registered since know. One no
// longer registered may have kept Sniff from accepting the object: all is due again.
func (a Analyzer) Since(before []string) (reassemble.Analyzer, bool) {
	left := slices.Clone(before)
	var added []reassemble.Analyzer
	for _, an := range a.Consulted() {
		if i := slices.Index(left, reassemble.SniffKey(an)); i >= 0 {
			left = slices.Delete(left, i, i+1)
		} else {
			added = append(added, an)
		}
	}
	if len(left) > 0 {
		return nil, false
	}
	a.since = &since{map[string]bool{}, func(head []byte, size int64) bool {
		return slices.ContainsFunc(added, func(an reassemble.Analyzer) bool { return an.Sniff(head, size, reassemble.Hint{}) })
	}}
	for _, s := range slices.Concat(a.Secrets, a.Recalled) {
		a.since.tried[s.framing()] = true
	}
	return a, true
}

// since is what an object left opaque before was tried with, and what knows formats now that
// did not then.
type since struct {
	tried map[string]bool // framings
	added func(head []byte, size int64) bool
}

// Sniff accepts whole AES blocks whose distinct blocks look like noise: ciphertext. ECB
// repeats a block wherever the plaintext does (an image's zeros), so the head as a whole
// may not look random; its distinct blocks do.
// It accepts by ciphertext shape alone, not by whether a key is loaded: a key may be
// recalled from the store, including one a sibling object's analysis remembered this run.
func (a Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= 2*aes.BlockSize && size%aes.BlockSize == 0 && len(head) >= 2*aes.BlockSize &&
		!media(head) && highEntropy(distinct(head)) && !a.known(head, size)
}

// mediaMagic begins compressed media, which reads as noise but is not ciphertext: an archive
// may hold thousands of images, each otherwise tried with every key.
var mediaMagic = [][]byte{
	[]byte("\x89PNG\r\n\x1a\n"),
	{0xff, 0xd8, 0xff}, // JPEG
	[]byte("RIFF"),     // WebP, WAV, AVI
	[]byte("OggS"),
	[]byte("GIF8"),
}

func media(head []byte) bool {
	return slices.ContainsFunc(mediaMagic, func(m []byte) bool { return bytes.HasPrefix(head, m) })
}

// distinct is b's aligned blocks, each once.
func distinct(b []byte) []byte {
	seen := make(map[[aes.BlockSize]byte]bool, len(b)/aes.BlockSize)
	var out []byte
	for i := 0; i+aes.BlockSize <= len(b); i += aes.BlockSize {
		k := [aes.BlockSize]byte(b[i : i+aes.BlockSize])
		if !seen[k] {
			seen[k] = true
			out = append(out, k[:]...)
		}
	}
	return out
}

func (a Analyzer) known(b []byte, size int64) bool { return a.Known != nil && a.Known(b, size) }

// highEntropy reports whether b is about as random as bytes get (8 bits a byte; text is
// under 5, machine code about 6).
func highEntropy(b []byte) bool {
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	var h float64
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / float64(len(b))
			h -= p * math.Log2(p)
		}
	}
	// A sample of n random bytes reads lower than 8 by about 255/(2n ln 2): 7.4 for 320
	// bytes. Structured data (text, code, filesystem metadata) is well under the margin.
	return h > 8-255/(2*float64(len(b))*math.Ln2)-0.5
}

// proven reports whether plain is plaintext rather than what a wrong key leaves.
func (a Analyzer) proven(plain []byte, size int64) bool {
	return a.known(plain, size) || structured(plain)
}

// structured reports whether b is low in entropy as plaintext is. Its distinct blocks are
// judged, not the whole: a wrong key turns ECB's repeated blocks into repeated noise, which
// is low in entropy only as a whole. Noise as a whole is noise in its distinct blocks too,
// and is turned away first: a wrong key's output, nearly always.
func structured(b []byte) bool {
	if len(b) < 1024 || highEntropy(b) {
		return false
	}
	d := distinct(b)
	return len(d) >= 2*aes.BlockSize && !highEntropy(d)
}

func (a Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	// Fold in keys remembered since the run began (a sibling object's carved key, say), live
	// so one found this ingest is tried on the rest.
	a.Secrets = slices.Concat(a.Secrets, recalled(emit.Recall))
	size := obj.Size()
	// The head and the block after it: with the IV in front, plaintext starts a block in.
	ct := make([]byte, min(size, headSize+aes.BlockSize)&^(aes.BlockSize-1))
	if _, err := obj.ReadAt(ct, 0); err != nil && err != io.EOF {
		return nil, err
	}
	keys := map[string]*keyTrial{}
	turnedDown := map[string]bool{} // keys whose plaintext Confirm refused
	for i, s := range a.Secrets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if turnedDown[string(s.Key)] {
			continue
		}
		t, ok := keys[string(s.Key)]
		if !ok {
			t = newKeyTrial(s.Key, ct)
			keys[string(s.Key)] = t
		}
		if t.blk == nil || !t.opens(a, s, size) {
			continue
		}
		d := &decrypter{ra: obj, blk: t.blk, s: s, ctSize: size}
		d.s = a.best(i, t.blk, d)
		p, err := a.propose(obj, d, emit)
		if errors.Is(err, errUnconfirmed) {
			turnedDown[string(s.Key)] = true
			continue
		}
		return p, err
	}
	return nil, errors.New("no secret opens it")
}

// keyTrial is one key's decryption of an object's head, shared by its framings: in CBC an
// IV changes only the first block, and the IV in front shifts the rest by a block, so a key
// is judged by structure once for CBC and once for ECB, and only a format's magic in the
// first block (Known) is looked for per IV.
type keyTrial struct {
	blk     cipher.Block
	ecb     []byte // each head block decrypted alone
	cbc     []byte // CBC plaintext from the second block on, whatever the IV
	withIV  []byte // a first block, then cbc: CBC plaintext, the first block per IV
	ecbOK   bool
	cbcOK   bool
	decided bool
}

func newKeyTrial(key, ct []byte) *keyTrial {
	blk, err := aes.NewCipher(key)
	if err != nil || len(ct) < 2*aes.BlockSize {
		return &keyTrial{}
	}
	t := &keyTrial{blk: blk, ecb: make([]byte, len(ct)), withIV: make([]byte, len(ct))}
	for i := 0; i < len(ct); i += aes.BlockSize {
		blk.Decrypt(t.ecb[i:], ct[i:])
	}
	t.cbc = t.withIV[aes.BlockSize:]
	subtle.XORBytes(t.cbc, t.ecb[aes.BlockSize:], ct[:len(ct)-aes.BlockSize])
	return t
}

// opens reports whether framing s of t's key proves right, as proven judges its plaintext
// head.
func (t *keyTrial) opens(a Analyzer, s Secret, size int64) bool {
	if a.since != nil && a.since.tried[s.framing()] {
		return t.known(a.since.added, s, size)
	}
	if !t.decided {
		t.ecbOK = structured(t.head(t.ecb, size))
		t.cbcOK = structured(t.head(t.cbc, size-aes.BlockSize))
		t.decided = true
	}
	shaped := t.cbcOK && (!s.IVPrefix || size > aes.BlockSize)
	if s.Mode == "ecb" {
		shaped = t.ecbOK
	}
	return shaped || t.known(a.known, s, size)
}

// known reports whether by knows the plaintext head framing s gives.
func (t *keyTrial) known(by func([]byte, int64) bool, s Secret, size int64) bool {
	switch {
	case s.Mode == "ecb":
		return by(t.head(t.ecb, size), size)
	case s.IVPrefix:
		return size > aes.BlockSize && by(t.head(t.cbc, size-aes.BlockSize), size-aes.BlockSize)
	}
	subtle.XORBytes(t.withIV[:aes.BlockSize], t.ecb[:aes.BlockSize], s.IV)
	return by(t.head(t.withIV, size), size)
}

// head is up to headSize bytes of plaintext b, of size in all.
func (t *keyTrial) head(b []byte, size int64) []byte { return b[:min(int64(len(b)), size, headSize)] }

// best picks, among every framing loaded for the key that opened the object (its IVs, a
// zero IV, ECB, the IV in front), the one that decrypts its head best. Structure proves
// the key, but framings of it differ mostly in the first block: in CBC only that block
// depends on the IV, and a zero IV over ECB or IV-prefixed ciphertext garbles or shifts
// little. A known format, and a first block whose bytes are plaintext's (evidence), win; of
// equals the earlier (the better named) stays, a guess Reconsider can find.
func (a Analyzer) best(i int, blk cipher.Block, d *decrypter) Secret {
	s := a.Secrets[i]
	best, bestScore := s, -1.0
	for _, c := range a.Secrets {
		if !bytes.Equal(c.Key, s.Key) {
			continue
		}
		if score, _ := a.score(&decrypter{ra: d.ra, blk: blk, s: c, ctSize: d.ctSize}); score > bestScore {
			best, bestScore = c, score
		}
	}
	return best
}

// shows is the evidence, in bits, that a first block is plaintext: noise reaches it less than
// once in 2^shows, as each bit is a doubling of the odds against noise. sniffs is what a
// format an analyzer knows counts for: more than noise does, less than a block that is
// plainly plaintext beside a chance two bytes of magic. named is what an IV Paired with the key
// counts for: more than noise that shows by chance, less than a format.
const (
	shows  = 12
	named  = 16
	sniffs = 20
)

// score is how well d's framing decrypts the head: -1 if not to plaintext, 0 if only what is
// alike under any IV is. shown is whether anything but that, its name too, says its IV is right.
func (a Analyzer) score(d *decrypter) (score float64, shown bool) {
	size := d.ctSize - d.base()
	if size <= 0 {
		return -1, false
	}
	head := make([]byte, min(size, headSize))
	k, _ := d.ReadAt(head, 0)
	head = head[:k]
	if !a.proven(head, size) {
		return -1, false
	}
	// With the IV in front the first block is the second of any other framing, whose IV may
	// be one not loaded: only a format starting there is evidence.
	if len(head) > aes.BlockSize && !d.s.IVPrefix {
		if e := evidence(head[:aes.BlockSize], head[aes.BlockSize:]); e >= shows {
			score, shown = e, true
		}
	}
	if a.known(head, size) {
		score += sniffs
		if !shown { // by the first block, or past it, as a file system is?
			for i := range head[:min(len(head), aes.BlockSize)] {
				head[i] ^= 0xff
			}
			shown = d.s.IVPrefix || !a.known(head, size)
		}
	}
	if d.s.Paired {
		score, shown = score+named, true
	}
	return score, shown
}

// evidence is the log2 of how much likelier first is as plaintext than as the noise a wrong
// IV makes of it. Plaintext's bytes are half as often as in rest, a quarter as in any
// plaintext (zeros, text), a quarter anything. Of 4,208 files' first blocks, of 311 kinds,
// 92% show, and of 252,480 of noise one: the rest are mostly a magic in text before binary.
func evidence(first, rest []byte) (bits float64) {
	var counts [256]int
	for _, c := range rest {
		counts[c]++
	}
	for _, c := range first {
		common := 0.0
		switch {
		case c == 0:
			common = 0.3
		case c < ' ':
			common = 0.1 / 31
		case c <= '~':
			common = 0.6 / 95
		}
		bits += math.Log2(256*(0.5*float64(counts[c])/float64(len(rest))+0.25*common) + 0.25)
	}
	return bits
}

// Reconsider judges the framing of rec, an aes-cbc@1 it proposed, against the others loaded
// for its key, as best does. The ciphertext's head is encrypted again from the plaintext's.
func (a Analyzer) Reconsider(_ context.Context, rec *reassemble.Recipe, input func(int) (io.ReaderAt, int64, error)) (better, guess bool, err error) {
	if rec.Op != aescbc.ID.String() || len(rec.Inputs) == 0 {
		return false, false, nil
	}
	var p aescbc.Params
	if err := json.Unmarshal(rec.Params, &p); err != nil {
		return false, false, err
	}
	key, kerr := hex.DecodeString(p.Key)
	iv, ierr := hex.DecodeString(p.IV)
	if err := errors.Join(kerr, ierr); err != nil {
		return false, false, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return false, false, err
	}
	plain, size, err := input(0)
	if err != nil {
		return false, false, err
	}
	b := make([]byte, min(size, headSize+aes.BlockSize))
	if _, err := plain.ReadAt(b, 0); err != nil && err != io.EOF {
		return false, false, err
	}
	if n := aes.BlockSize - len(b)%aes.BlockSize; int64(len(b)) == size && p.Padding == "pkcs7" {
		b = append(b, bytes.Repeat([]byte{byte(n)}, n)...)
	}
	b = b[:len(b)&^(aes.BlockSize-1)]
	switch {
	case p.Mode == "ecb":
		for i := 0; i < len(b); i += aes.BlockSize {
			blk.Encrypt(b[i:], b[i:])
		}
	case len(iv) != aes.BlockSize:
		return false, false, fmt.Errorf("aes: an IV of %d bytes", len(iv))
	default:
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(b, b)
		if p.IVPrefix {
			b = slices.Concat(iv, b)
		}
	}
	score := func(s Secret) (float64, bool) {
		return a.score(&decrypter{ra: bytes.NewReader(b), blk: blk, s: s, ctSize: rec.Target.Size})
	}
	is, all := Secret{Key: key, IV: iv, Mode: p.Mode, IVPrefix: p.IVPrefix}, slices.Concat(a.Secrets, a.Recalled)
	is.Paired = slices.ContainsFunc(all, func(s Secret) bool { return s.Paired && s.framing() == is.framing() })
	now, shown := score(is)
	enough := max(now, 0) + shows
	if is.Paired && now == named { // by its name alone
		enough = sniffs
	}
	for _, s := range all {
		if !bytes.Equal(s.Key, key) {
			continue
		}
		if e, _ := score(s); e >= enough {
			return true, false, nil
		}
	}
	return false, p.Mode == "cbc" && !shown, nil
}

func (a Analyzer) propose(obj reassemble.Object, d *decrypter, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	params := aescbc.Params{Key: hex.EncodeToString(d.s.Key), Mode: d.s.Mode, IVPrefix: d.s.IVPrefix, Padding: "none"}
	if d.pkcs7(d.ctSize-d.base()) > 0 {
		params.Padding = "pkcs7"
	}
	if d.s.Mode == "cbc" {
		iv := d.s.IV
		if d.s.IVPrefix {
			iv = make([]byte, aes.BlockSize)
			if _, err := obj.ReadAt(iv, 0); err != nil {
				return nil, err
			}
		}
		params.IV = hex.EncodeToString(iv)
	}
	// Read through the op's own inverse, the plaintext's recipe is proven, not rebuilt.
	plain, err := aescbc.Decrypt(params, obj, obj.Size())
	if err != nil {
		return nil, err
	}
	// A key only a sniff of the head proved: a wrong key's noise starts with a format's few
	// bytes of magic often enough over thousands of keys, so the format must hold to its end.
	head := make([]byte, min(plain.Size(), headSize))
	if k, err := plain.ReadAt(head, 0); err != nil && err != io.EOF {
		return nil, err
	} else if head = head[:k]; !structured(head) && a.Confirm != nil && !a.Confirm(plain, plain.Size(), head) {
		return nil, errUnconfirmed
	}
	hint := reassemble.Hint{}
	if p := obj.Hint().Path; p != "" {
		dir, base := path.Split(p)
		hint.Path = dir + strings.TrimSuffix(strings.TrimPrefix(base, "enc_"), ".enc")
	}
	in, err := emit.Child(io.NewSectionReader(plain, 0, plain.Size()), hint)
	if err != nil {
		return nil, err
	}
	inputs := []reassemble.InputSpec{in}
	// CBC checkpoints, copied from the ciphertext: a range then encrypts from the one before it.
	params.Checkpoint = aescbc.DefaultCheckpoint
	if n := params.Checkpoints(d.ctSize - d.base()); n > 0 {
		cps := make([]byte, n*aes.BlockSize)
		for k := range n {
			if _, err := obj.ReadAt(cps[k*aes.BlockSize:(k+1)*aes.BlockSize], d.base()+(k+1)*params.Checkpoint-aes.BlockSize); err != nil {
				return nil, err
			}
		}
		var ci reassemble.InputSpec
		if len(cps) <= reassemble.MaxInline {
			ci, err = emit.Data(cps)
		} else {
			ci, err = emit.Raw(bytes.NewReader(cps))
		}
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, ci)
	} else {
		params.Checkpoint = 0
	}
	return &reassemble.Proposal{
		Op:      aescbc.ID,
		Params:  params,
		Inputs:  inputs,
		Entries: []reassemble.Entry{{Input: 0, Path: hint.Path}},
		// With checkpoints the proof by inverse, which takes one input, cannot judge it; it
		// holds anyway: Decrypt read the plaintext only once it was sure the plaintext
		// encrypts back to obj, and the checkpoints are obj's own blocks.
		Verified: len(inputs) > 1,
	}, nil
}

// Recheck holds rec, an aes-cbc@1 it proposed, to what it would take now: plaintext that is
// structured, or that an analyzer sniffing it confirms to its end, which only full reads.
// The key is the recipe's, so no secrets are needed.
func (a Analyzer) Recheck(_ context.Context, rec *reassemble.Recipe, input func(int) (io.ReaderAt, int64, error), full bool) (ok, settled bool, err error) {
	if rec.Op != aescbc.ID.String() || len(rec.Inputs) == 0 {
		return true, true, nil
	}
	plain, size, err := input(0)
	if err != nil {
		return false, false, err
	}
	head := make([]byte, min(size, headSize))
	k, err := plain.ReadAt(head, 0)
	if err != nil && err != io.EOF {
		return false, false, err
	}
	head = head[:k]
	switch {
	case structured(head) || a.Confirm == nil:
		return true, true, nil
	case !full:
		return false, false, nil
	}
	return a.Confirm(plain, size, head), true, nil
}

// decrypter reads the plaintext of a ciphertext by range, padding included: in CBC a block
// decrypts from itself and the block before it alone.
type decrypter struct {
	ra     io.ReaderAt
	blk    cipher.Block
	s      Secret
	ctSize int64
}

// base is the ciphertext offset of plaintext offset 0.
func (d *decrypter) base() int64 {
	if d.s.IVPrefix {
		return aes.BlockSize
	}
	return 0
}

func (d *decrypter) ReadAt(p []byte, off int64) (int, error) {
	size := d.ctSize - d.base()
	if off < 0 {
		return 0, errors.New("aes: negative offset")
	}
	if off >= size {
		return 0, io.EOF
	}
	want := min(int64(len(p)), size-off)
	start := off &^ (aes.BlockSize - 1)
	end := (off + want + aes.BlockSize - 1) &^ (aes.BlockSize - 1)
	// The ciphertext block before start chains into it; the first has the IV instead,
	// unless the IV is that block.
	lead := int64(aes.BlockSize)
	if d.s.Mode == "ecb" || start == 0 && !d.s.IVPrefix {
		lead = 0
	}
	buf := make([]byte, end-start+lead)
	if _, err := d.ra.ReadAt(buf, d.base()+start-lead); err != nil && err != io.EOF {
		return 0, err
	}
	plain := make([]byte, end-start)
	if d.s.Mode == "ecb" {
		for i := 0; i < len(plain); i += aes.BlockSize {
			d.blk.Decrypt(plain[i:], buf[i:])
		}
	} else {
		iv := d.s.IV
		if lead > 0 {
			iv = buf[:aes.BlockSize]
		}
		cipher.NewCBCDecrypter(d.blk, iv).CryptBlocks(plain, buf[lead:])
	}
	n := copy(p, plain[off-start:])
	if int64(n) < int64(len(p)) {
		return n, io.EOF
	}
	return n, nil
}

// pkcs7 is the length of a valid PKCS#7 pad ending size bytes of plaintext, or 0.
func (d *decrypter) pkcs7(size int64) int64 {
	if size < aes.BlockSize {
		return 0
	}
	last := make([]byte, aes.BlockSize)
	if _, err := d.ReadAt(last, size-aes.BlockSize); err != nil && err != io.EOF {
		return 0
	}
	n := int(last[aes.BlockSize-1])
	if n < 1 || n > aes.BlockSize {
		return 0
	}
	for _, b := range last[aes.BlockSize-n:] {
		if int(b) != n {
			return 0
		}
	}
	return int64(n)
}
