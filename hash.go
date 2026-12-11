package reassemble

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"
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

// Digester computes all of an object's digests in one pass.
type Digester struct {
	s256, s1, m5 hash.Hash
	n            int64
}

func NewDigester() *Digester {
	return &Digester{s256: sha256.New(), s1: sha1.New(), m5: md5.New()}
}

func (d *Digester) Write(p []byte) (int, error) {
	d.s256.Write(p)
	d.s1.Write(p)
	d.m5.Write(p)
	d.n += int64(len(p))
	return len(p), nil
}

func (d *Digester) Sum() Digests {
	var r Digests
	d.s256.Sum(r.SHA256[:0])
	d.s1.Sum(r.SHA1[:0])
	d.m5.Sum(r.MD5[:0])
	r.Size = d.n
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
