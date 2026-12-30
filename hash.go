package reassemble

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/W-Floyd/go-reassemble/internal/chunktree"
	"github.com/zeebo/blake3"
)

// Hash is an object's identity hash, its only address: the store's HashAlgo of its bytes.
type Hash [32]byte

func (h Hash) String() string                { return hex.EncodeToString(h[:]) }
func (h Hash) MarshalText() ([]byte, error)  { return []byte(h.String()), nil }
func (h *Hash) UnmarshalText(b []byte) error { return decodeHex(h[:], string(b)) }

// ParseHash parses an identity hash in lowercase hex.
func ParseHash(s string) (Hash, error) {
	var h Hash
	return h, decodeHex(h[:], s)
}

// decodeHex accepts lowercase only, so every digest has one spelling.
func decodeHex(dst []byte, s string) error {
	if len(s) != 2*len(dst) {
		return fmt.Errorf("reassemble: digest %q: want %d hex digits", s, 2*len(dst))
	}
	if strings.ToLower(s) != s {
		return fmt.Errorf("reassemble: digest %q: not lowercase", s)
	}
	_, err := hex.Decode(dst, []byte(s))
	return err
}

// HashAlgo is the function a store names objects by, chosen when it is created and never
// changed: two names for the same bytes would split deduplication. Both are 32 bytes.
type HashAlgo string

const (
	// HashBLAKE3 is the default: on CPUs without SHA instructions it is about 8x SHA-256
	// on one core (spike/hashalgo).
	HashBLAKE3 HashAlgo = "blake3"
	HashSHA256 HashAlgo = "sha256"
)

// DefaultHash names new stores.
const DefaultHash = HashBLAKE3

// ParseHashAlgo reads "blake3" or "sha256".
func ParseHashAlgo(s string) (HashAlgo, error) {
	switch a := HashAlgo(s); a {
	case HashBLAKE3, HashSHA256:
		return a, nil
	}
	return "", fmt.Errorf("reassemble: unknown hash %q (want blake3 or sha256)", s)
}

// New returns a hash.Hash computing a, which also takes the object's table of range checks
// (chunktree; tableOf). It hashes a stream on one core: ingest hashes many streams at once,
// and spreading each across every core lost with cores scarce (an ingest of nested tars on 4
// of 16 cores: 0.5 against 0.73 GB/s), while one core a stream already reaches the trial
// server's disk (1.9 GB/s). For BLAKE3 the identity hash is the root of the table's leaves,
// so the table costs no second pass (3.0 GB/s on one M4 core, against zeebo/blake3's 2.2).
func (a HashAlgo) New() hash.Hash { return chunktree.New(a == HashBLAKE3, false) }

// tableOf is the range-check table h took, if it is New's and the object has one.
func tableOf(h hash.Hash) []byte {
	if t, ok := h.(*chunktree.Hasher); ok {
		return t.Table()
	}
	return nil
}

// Sum is a of b.
func (a HashAlgo) Sum(b []byte) Hash {
	if a == HashSHA256 {
		return sha256.Sum256(b)
	}
	return blake3.Sum256(b)
}

// Digests is a of b, with its size.
func (a HashAlgo) Digests(b []byte) Digests { return Digests{a.Sum(b), int64(len(b))} }

// Digests name an object: its identity hash and size. Other digests are aliases, computed
// apart from ingest by the alias step (Archive.Aliases).
type Digests struct {
	ID   Hash
	Size int64
}

// Digester takes an object's identity hash and size as it is written: past digestChunk
// bytes, on a goroutine of its own, so the writer can hash something else meanwhile (a pass
// hashes a container and its member at once).
type Digester struct {
	id   hash.Hash
	m    *multiHash
	keep func(Digests, []byte) // records the table, once
}

func NewDigester(a HashAlgo) *Digester {
	h := a.New()
	return &Digester{id: h, m: newMultiHash([]io.Writer{h})}
}

// DefaultWideHash is WithWideHash's default. On idle cores, BLAKE3 across cores beats one
// core a stream at every size from 64 MiB (benchmark wide-hash, with lukechampine.com/blake3:
// 2.1 against 12 GB/s for one stream on a 16-core M4, 2.0 against 8 GB/s on the 40-core trial
// server; chunktree's groups across cores, 26 GB/s on the M4), and ties only
// once every core has a stream. With two others wanting each core it makes 3 to 4 GB/s on the M4,
// one goroutine about 1. Size stands in for how many are hashed at once: few objects this large are.
const DefaultWideHash = 1 << 30

// newDigester is NewDigester for an object of size bytes (-1 if unknown): hashed across
// cores from WithWideHash's size, and recording the object's range-check table.
func (a *Archive) newDigester(size int64) *Digester {
	from := a.wideHash.Load()
	wide := a.id == HashBLAKE3 && from > 0 && size >= from
	h := chunktree.New(a.id == HashBLAKE3, wide)
	m := newMultiHash([]io.Writer{h})
	m.direct = wide
	return &Digester{h, m, a.keepTable}
}

// keepTable records the range-check table of the object d names, if it has one. The store
// keeps the first: a table is a function of the bytes, which d names. Without one, a range
// of the object builds it whole once to take it (OpenRange), so a failure here costs time,
// not correctness.
func (a *Archive) keepTable(d Digests, t []byte) {
	if t == nil {
		return
	}
	if err := a.store.AddChunkTable(d.ID, t); err != nil {
		a.logf("%s: range table: %v", d.ID, err)
	}
}

func (d *Digester) Write(p []byte) (int, error) { return d.m.Write(p) }

// Sum may be called more than once; writing after it is not allowed.
func (d *Digester) Sum() Digests {
	d.m.wait()
	r := Digests{Size: d.m.n}
	d.id.Sum(r.ID[:0])
	if d.keep != nil {
		d.keep(r, tableOf(d.id))
		d.keep = nil
	}
	return r
}

// digestWriter is a Digester or a sizeWriter.
type digestWriter interface {
	io.Writer
	Sum() Digests
}

// multiHash feeds every hash the same bytes in one pass. Up to digestChunk bytes are hashed
// as they are written. Past that, writes are gathered into chunks that each hash takes on
// its own goroutine, so a large object hashes at the slowest hash's rate rather than at all
// of theirs combined, and the writer moves on while they work.
type multiHash struct {
	h    []io.Writer // hashes, or groups of them (alias.go)
	n    int64
	cur  *[]byte         // the chunk being gathered
	prev []chan struct{} // closed once that hash has taken the last chunk dispatched
	sem  chan struct{}   // chunks in flight; nil until the first is dispatched
	// direct is that h hands its work to goroutines itself: another before it is one more turn to
	// wait for when every core is busy.
	direct bool
}

const (
	digestChunk    = 1 << 20
	digestInflight = 4
)

var digestBufs = sync.Pool{New: func() any { b := make([]byte, 0, digestChunk); return &b }}

func newMultiHash(hs []io.Writer) *multiHash {
	return &multiHash{h: hs, prev: make([]chan struct{}, len(hs))}
}

func (d *multiHash) Write(p []byte) (int, error) {
	n := len(p)
	if d.direct || d.sem == nil && d.n+int64(n) <= digestChunk {
		// Small objects, the most numerous, never pay for goroutines or copies.
		for _, h := range d.h {
			h.Write(p)
		}
		d.n += int64(n)
		return n, nil
	}
	if d.sem == nil {
		d.sem = make(chan struct{}, digestInflight)
	}
	d.n += int64(n)
	for len(p) > 0 {
		if d.cur == nil {
			d.cur = digestBufs.Get().(*[]byte)
		}
		b := *d.cur
		k := copy(b[len(b):cap(b)], p)
		*d.cur, p = b[:len(b)+k], p[k:]
		if len(*d.cur) == cap(*d.cur) {
			d.dispatch()
		}
	}
	return n, nil
}

// dispatch hands the gathered chunk to every hash. Each takes it after the chunk before,
// and the last to finish returns the buffer.
func (d *multiHash) dispatch() {
	buf := d.cur
	d.cur = nil
	d.sem <- struct{}{}
	left := new(atomic.Int32)
	left.Store(int32(len(d.h)))
	for i, h := range d.h {
		prev, done := d.prev[i], make(chan struct{})
		d.prev[i] = done
		go func() {
			if prev != nil {
				<-prev
			}
			h.Write(*buf)
			close(done)
			if left.Add(-1) == 0 {
				*buf = (*buf)[:0]
				digestBufs.Put(buf)
				<-d.sem
			}
		}()
	}
}

// wait returns once every hash has taken every byte written; it is safe to call more than once.
func (d *multiHash) wait() {
	if d.cur != nil {
		d.dispatch()
	}
	for _, c := range d.prev {
		if c != nil {
			<-c
		}
	}
}

// DigestKind names a digest that finds objects: the identity hash, or an alias.
type DigestKind string

const (
	// KindID is the store's identity hash, whichever it is; "blake3" and "sha256" name it
	// too in a store of that hash.
	KindID     DigestKind = "id"
	KindBLAKE3 DigestKind = "blake3"
)

// Digest is a digest of some kind, for lookup. Size, if not negative, is the object's size:
// short checksums collide, and their lookups take it to narrow the matches.
type Digest struct {
	Kind DigestKind
	Hex  string
	Size int64
}

// NoSize is a Digest's Size when the size is not part of the lookup.
const NoSize = -1

func (d Digest) String() string {
	s := string(d.Kind) + ":" + d.Hex
	if d.Size >= 0 {
		s += "@" + strconv.FormatInt(d.Size, 10)
	}
	return s
}

// IsIdentity reports whether d names objects in a store of hash a by their identity hash.
func (d Digest) IsIdentity(a HashAlgo) bool {
	return d.Kind == KindID || d.Kind == DigestKind(a)
}

// ParseDigest reads "KIND:HEX", or bare hex whose length says its kind (64 digits: the
// identity hash; 40: SHA-1; 32: MD5; 128: SHA-512), either followed by "@SIZE" to match
// only objects of that size. An S3 ETag's "-N" part count may follow its hex; it is implied
// by the size, and ignored.
func ParseDigest(s string) (Digest, error) {
	d := Digest{Size: NoSize}
	if body, size, ok := strings.Cut(s, "@"); ok {
		n, err := strconv.ParseInt(size, 10, 64)
		if err != nil || n < 0 || strconv.FormatInt(n, 10) != size {
			return Digest{}, fmt.Errorf("reassemble: digest %q: bad size", s)
		}
		s, d.Size = body, n
	}
	kind, h, ok := strings.Cut(s, ":")
	if !ok {
		h = s
		switch len(s) {
		case 64:
			kind = string(KindID)
		case 40:
			kind = string(KindSHA1)
		case 32:
			kind = string(KindMD5)
		case 128:
			kind = string(KindSHA512)
		default:
			return Digest{}, fmt.Errorf("reassemble: %q is not a digest (name its kind, as crc32:HEX)", s)
		}
	}
	d.Kind = DigestKind(kind)
	n := 32
	switch d.Kind {
	case KindID, KindBLAKE3:
	default:
		spec, ok := aliasSpecs[d.Kind]
		if !ok {
			return Digest{}, fmt.Errorf("reassemble: unknown digest kind %q", kind)
		}
		n = spec.size
		if spec.parts > 0 {
			if hx, count, ok := strings.Cut(h, "-"); ok {
				if c, err := strconv.Atoi(count); err != nil || c <= 0 || strconv.Itoa(c) != count {
					return Digest{}, fmt.Errorf("reassemble: digest %q: bad part count", s)
				}
				h = hx
			}
		}
	}
	if err := decodeHex(make([]byte, n), h); err != nil {
		return Digest{}, err
	}
	d.Hex = h
	return d, nil
}

// ErrNotFound is returned for an object, recipe or ref the store does not have.
var ErrNotFound = errors.New("reassemble: not found")

// ErrDamaged is returned for what is in trash but not as it was deleted, or stored but does
// not decode.
var ErrDamaged = errors.New("reassemble: damaged")
