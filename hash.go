package reassemble

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"sync"
	"sync/atomic"
)

// Hash is an object's SHA-256, its only address.
type Hash [32]byte

// SHA1 and MD5 are lookup keys only: both have practical collisions.
type (
	SHA1 [20]byte
	MD5  [16]byte
)

func (h Hash) String() string { return hex.EncodeToString(h[:]) }
func (h SHA1) String() string { return hex.EncodeToString(h[:]) }
func (h MD5) String() string  { return hex.EncodeToString(h[:]) }

func (h Hash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }
func (h SHA1) MarshalText() ([]byte, error) { return []byte(h.String()), nil }
func (h MD5) MarshalText() ([]byte, error)  { return []byte(h.String()), nil }

func (h *Hash) UnmarshalText(b []byte) error { return decodeHex(h[:], string(b)) }
func (h *SHA1) UnmarshalText(b []byte) error { return decodeHex(h[:], string(b)) }
func (h *MD5) UnmarshalText(b []byte) error  { return decodeHex(h[:], string(b)) }

// ParseHash parses a SHA-256 in lowercase hex.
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

// Digests are what is known about an object's bytes without reading them again.
type Digests struct {
	SHA256 Hash
	SHA1   SHA1
	MD5    MD5
	Size   int64
}

// Digester computes all of an object's digests in one pass. Up to digestChunk bytes are hashed
// as they are written. Past that, writes are gathered into chunks that each digest takes on
// its own goroutine, so a large object hashes at the slowest digest's rate (MD5's) rather
// than at the three's combined, and the writer moves on while they work.
type Digester struct {
	h    [3]hash.Hash // SHA-256, SHA-1, MD5
	n    int64
	cur  *[]byte          // the chunk being gathered
	prev [3]chan struct{} // closed once that digest has taken the last chunk dispatched
	sem  chan struct{}    // chunks in flight; nil until the first is dispatched
}

const (
	digestChunk    = 1 << 20
	digestInflight = 4
)

var digestBufs = sync.Pool{New: func() any { b := make([]byte, 0, digestChunk); return &b }}

func NewDigester() *Digester {
	return &Digester{h: [3]hash.Hash{sha256.New(), sha1.New(), md5.New()}}
}

func (d *Digester) Write(p []byte) (int, error) {
	n := len(p)
	if d.sem == nil && d.n+int64(n) <= digestChunk {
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

// dispatch hands the gathered chunk to every digest. Each takes it after the chunk before,
// and the last to finish returns the buffer.
func (d *Digester) dispatch() {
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

func (d *Digester) Sum() Digests {
	if d.cur != nil {
		d.dispatch()
	}
	for _, c := range d.prev {
		if c != nil {
			<-c
		}
	}
	var r Digests
	d.h[0].Sum(r.SHA256[:0])
	d.h[1].Sum(r.SHA1[:0])
	d.h[2].Sum(r.MD5[:0])
	r.Size = d.n
	return r
}

// digestWriter is a Digester or a sha256Digester.
type digestWriter interface {
	io.Writer
	Sum() Digests
}

// sha256Digester takes SHA-256 alone, at about four times the speed of all three digests:
// enough to name bytes, or to check them against a name. Its Sum leaves SHA-1 and MD5 zero.
type sha256Digester struct {
	h hash.Hash
	n int64
}

func newSHA256Digester() *sha256Digester { return &sha256Digester{h: sha256.New()} }

func (d *sha256Digester) Write(p []byte) (int, error) {
	d.h.Write(p)
	d.n += int64(len(p))
	return len(p), nil
}

func (d *sha256Digester) Sum() Digests {
	r := Digests{Size: d.n}
	d.h.Sum(r.SHA256[:0])
	return r
}

// DigestKind names a digest algorithm the store indexes.
type DigestKind string

const (
	KindSHA256 DigestKind = "sha256"
	KindSHA1   DigestKind = "sha1"
	KindMD5    DigestKind = "md5"
)

// Digest is a digest of any indexed kind, for lookup.
type Digest struct {
	Kind DigestKind
	Hex  string
}

func (d Digest) String() string { return string(d.Kind) + ":" + d.Hex }

// ParseDigest reads "sha256:…", "sha1:…" or "md5:…", or bare hex whose length says its kind.
func ParseDigest(s string) (Digest, error) {
	kind, h, ok := strings.Cut(s, ":")
	if !ok {
		h = s
		switch len(s) {
		case 64:
			kind = string(KindSHA256)
		case 40:
			kind = string(KindSHA1)
		case 32:
			kind = string(KindMD5)
		default:
			return Digest{}, fmt.Errorf("reassemble: %q is not a digest", s)
		}
	}
	var n int
	switch DigestKind(kind) {
	case KindSHA256:
		n = 32
	case KindSHA1:
		n = 20
	case KindMD5:
		n = 16
	default:
		return Digest{}, fmt.Errorf("reassemble: unknown digest kind %q", kind)
	}
	if err := decodeHex(make([]byte, n), h); err != nil {
		return Digest{}, err
	}
	return Digest{DigestKind(kind), h}, nil
}

// ErrNotFound is returned for an object, recipe or ref the store does not have.
var ErrNotFound = errors.New("reassemble: not found")
