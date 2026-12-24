package reassemble

import (
	"cmp"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"hash/adler32"
	"hash/crc32"
	"hash/crc64"
	"io"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/cespare/xxhash/v2"
)

// Alias kinds: digests other systems publish, or formats record beside compressed data so
// that the data can be found without decompressing it. Every one is computed from an
// object's bytes by the alias step, never copied from what a container declares.
const (
	KindSHA256     DigestKind = "sha256"
	KindSHA1       DigestKind = "sha1"
	KindMD5        DigestKind = "md5"
	KindSHA512     DigestKind = "sha512"
	KindGitSHA1    DigestKind = "git-sha1"   // git's blob id: SHA-1 of "blob <size>\0" and the bytes
	KindGitSHA256  DigestKind = "git-sha256" // the same in a SHA-256 repository
	KindS3x8M      DigestKind = "s3-8m"      // S3's multipart ETag for 8 MiB parts: MD5 of the parts' MD5s
	KindS3x16M     DigestKind = "s3-16m"     // the same for 16 MiB parts
	KindDropbox    DigestKind = "dropbox"    // Dropbox's content hash: SHA-256 of 4 MiB blocks' SHA-256s
	KindCRC32      DigestKind = "crc32"      // IEEE: zip, gzip, 7z, PNG
	KindAdler32    DigestKind = "adler32"    // zlib
	KindXXH64      DigestKind = "xxh64"      // zstd frames
	KindXXH32      DigestKind = "xxh32"      // LZ4 frames
	KindCRC64      DigestKind = "crc64"      // CRC-64/XZ (ECMA-182 polynomial, reflected): xz
	KindCRC32BZIP2 DigestKind = "crc32-bzip2"
)

type aliasSpec struct {
	size  int   // digest bytes
	parts int64 // a multipart ETag's part size; 0 if not one
	new   func(size int64) hash.Hash
}

var aliasSpecs = map[DigestKind]aliasSpec{
	KindSHA256:     {32, 0, func(int64) hash.Hash { return sha256.New() }},
	KindSHA1:       {20, 0, func(int64) hash.Hash { return sha1.New() }},
	KindMD5:        {16, 0, func(int64) hash.Hash { return md5.New() }},
	KindSHA512:     {64, 0, func(int64) hash.Hash { return sha512.New() }},
	KindGitSHA1:    {20, 0, func(n int64) hash.Hash { return gitBlob(sha1.New(), n) }},
	KindGitSHA256:  {32, 0, func(n int64) hash.Hash { return gitBlob(sha256.New(), n) }},
	KindS3x8M:      {16, 8 << 20, func(int64) hash.Hash { return newBlockHash(md5.New, 8<<20, true) }},
	KindS3x16M:     {16, 16 << 20, func(int64) hash.Hash { return newBlockHash(md5.New, 16<<20, true) }},
	KindDropbox:    {32, 0, func(int64) hash.Hash { return newBlockHash(sha256.New, 4<<20, false) }},
	KindCRC32:      {4, 0, func(int64) hash.Hash { return crc32.NewIEEE() }},
	KindAdler32:    {4, 0, func(int64) hash.Hash { return adler32.New() }},
	KindXXH64:      {8, 0, func(int64) hash.Hash { return xxhash.New() }},
	KindXXH32:      {4, 0, func(int64) hash.Hash { return newXXH32() }},
	KindCRC64:      {8, 0, func(int64) hash.Hash { return crc64.New(crc64ECMA) }},
	KindCRC32BZIP2: {4, 0, func(int64) hash.Hash { return &crc32BZIP2{crc: ^uint32(0)} }},
}

var crc64ECMA = crc64.MakeTable(crc64.ECMA)

// AllAliasKinds is every alias kind, in a fixed order: a new store's setting.
func AllAliasKinds() []DigestKind {
	return []DigestKind{KindSHA256, KindSHA1, KindMD5, KindSHA512, KindGitSHA1, KindGitSHA256, KindS3x8M, KindS3x16M,
		KindDropbox, KindCRC32, KindAdler32, KindXXH64, KindXXH32, KindCRC64, KindCRC32BZIP2}
}

// DefaultAliasKinds are a new store's kinds, which an ingest taking aliases waits for: none.
// A large object hashes at its slowest kind's rate: SHA-256 without SHA instructions (~480
// MB/s) set the pace of a release's ingest.
func DefaultAliasKinds() []DigestKind { return []DigestKind{} }

// DefaultOptionalAliasKinds are a new store's optional kinds: every kind, for Archive.Aliases
// to compute when nothing is being ingested.
func DefaultOptionalAliasKinds() []DigestKind {
	return slices.DeleteFunc(AllAliasKinds(), func(k DigestKind) bool { return slices.Contains(DefaultAliasKinds(), k) })
}

// IsAliasKind reports whether k is an alias kind.
func IsAliasKind(k DigestKind) bool { _, ok := aliasSpecs[k]; return ok }

// IsShort reports whether k's digests are short enough to collide by chance (64 bits or
// fewer): a lookup by one may find several objects, and a match is only a candidate.
func IsShort(k DigestKind) bool { s, ok := aliasSpecs[k]; return ok && s.size <= 8 }

// ParseAliasKinds reads a comma-separated list of alias kinds, "all", or "none".
func ParseAliasKinds(s string) ([]DigestKind, error) {
	switch s {
	case "all":
		return AllAliasKinds(), nil
	case "none", "":
		return []DigestKind{}, nil
	}
	var out []DigestKind
	for _, f := range strings.Split(s, ",") {
		k := DigestKind(strings.TrimSpace(f))
		if !IsAliasKind(k) {
			return nil, fmt.Errorf("reassemble: unknown alias kind %q", f)
		}
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out, nil
}

// aliasKindsFor drops from kinds what is the identity in a store of hash a.
func aliasKindsFor(a HashAlgo, kinds []DigestKind) []DigestKind {
	return slices.DeleteFunc(slices.Clone(kinds), func(k DigestKind) bool { return k == DigestKind(a) })
}

// Alias is one digest of an object's bytes other than its identity hash.
type Alias struct {
	Kind   DigestKind
	Digest []byte
}

// HashBytes is b's digests of kinds, in their order: alias kinds, or identity hashes by name.
func HashBytes(b []byte, kinds ...DigestKind) ([]Alias, error) {
	out := make([]Alias, len(kinds))
	for i, k := range kinds {
		if k == KindBLAKE3 {
			h := HashBLAKE3.Sum(b)
			out[i] = Alias{k, h[:]}
			continue
		}
		s, ok := aliasSpecs[k]
		if !ok {
			return nil, fmt.Errorf("reassemble: unknown digest kind %q", k)
		}
		h := s.new(int64(len(b)))
		h.Write(b)
		out[i] = Alias{k, h.Sum(nil)}
	}
	return out, nil
}

// Format spells a's digest as its kind's users do, for an object of size bytes: hex, and
// for an S3 ETag the part count after it.
func (a Alias) Format(size int64) string {
	s := hex.EncodeToString(a.Digest)
	if p := aliasSpecs[a.Kind].parts; p > 0 {
		s += "-" + strconv.FormatInt(max(1, (size+p-1)/p), 10)
	}
	return s
}

// aliasDrop makes kinds optional: their hashes stop, unfinished and unrecorded, once dropped
// is set, which a pool does when its ingest's own work ends, so that they never hold it up.
type aliasDrop struct {
	optional map[DigestKind]bool
	dropped  atomic.Bool
}

// keep is kinds less the optional ones once they are dropped.
func (d *aliasDrop) keep(kinds []DigestKind) []DigestKind {
	if d == nil || !d.dropped.Load() {
		return kinds
	}
	return slices.DeleteFunc(slices.Clone(kinds), func(k DigestKind) bool { return d.optional[k] })
}

// droppable is an optional kind's hash: past the drop it takes nothing more, and is not summed.
type droppable struct {
	hash.Hash
	drop *atomic.Bool
	dead bool // written only by the goroutine writing, read after its writes
}

func (d *droppable) Write(p []byte) (int, error) {
	if !d.dead && d.drop.Load() {
		d.dead = true
	}
	if !d.dead {
		d.Hash.Write(p)
	}
	return len(p), nil
}

// aliasHasher computes aliases of one object of a known size, with its identity hash, from
// one read of it: once the object is large, each hash on its own goroutine (multiHash), or
// the hashes in groups, a goroutine each, balanced by their speed.
type aliasHasher struct {
	kinds []DigestKind
	hs    []hash.Hash // the identity hash, then kinds'
	m     *multiHash
}

// newAliasHasher hashes on up to groups goroutines; 0 is one per hash. drop, if not nil,
// makes some kinds optional.
func newAliasHasher(a HashAlgo, kinds []DigestKind, size int64, groups int, drop *aliasDrop) *aliasHasher {
	hs := []hash.Hash{a.New()}
	for _, k := range kinds {
		h := aliasSpecs[k].new(size)
		if drop != nil && drop.optional[k] {
			h = &droppable{Hash: h, drop: &drop.dropped}
		}
		hs = append(hs, h)
	}
	ws := make([]io.Writer, len(hs))
	for i, h := range hs {
		ws[i] = h
	}
	if groups > 0 && groups < len(hs) {
		ws = groupHashes(a, kinds, hs, groups)
	}
	return &aliasHasher{kinds: kinds, hs: hs, m: newMultiHash(ws)}
}

// hashCost is roughly how long each kind takes per byte, without SHA instructions, relative
// to SHA-256: what groupHashes balances.
var hashCost = map[DigestKind]float64{
	KindSHA256: 1, KindGitSHA256: 1, KindDropbox: 1, KindSHA512: 0.7, KindMD5: 0.6, KindS3x8M: 0.6, KindS3x16M: 0.6,
	KindSHA1: 0.5, KindGitSHA1: 0.5, KindCRC32BZIP2: 0.3, KindCRC64: 0.2,
}

// groupHashes deals hs, the identity hash then kinds', into n writers, costliest first,
// each to the group with the least cost so far.
func groupHashes(a HashAlgo, kinds []DigestKind, hs []hash.Hash, n int) []io.Writer {
	cost := func(i int) float64 {
		if i == 0 {
			if a == HashSHA256 {
				return 1
			}
			return 0.2
		}
		if c, ok := hashCost[kinds[i-1]]; ok {
			return c
		}
		return 0.05
	}
	order := make([]int, len(hs))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(x, y int) int { return cmp.Compare(cost(y), cost(x)) })
	groups := make([]multiWriter, n)
	load := make([]float64, n)
	for _, i := range order {
		g := slices.Index(load, slices.Min(load))
		groups[g] = append(groups[g], hs[i])
		load[g] += cost(i)
	}
	ws := make([]io.Writer, n)
	for i, g := range groups {
		ws[i] = g
	}
	return ws
}

// multiWriter writes to each of its hashes in turn; hashes never fail.
type multiWriter []hash.Hash

func (m multiWriter) Write(p []byte) (int, error) {
	for _, h := range m {
		h.Write(p)
	}
	return len(p), nil
}

func (h *aliasHasher) Write(p []byte) (int, error) { return h.m.Write(p) }

// Sum is the identity digests of what was written, and its aliases: every kind's, but an
// optional kind's dropped before it took everything.
func (h *aliasHasher) Sum() (Digests, []Alias) {
	h.m.wait()
	d := Digests{Size: h.m.n}
	h.hs[0].Sum(d.ID[:0])
	as := make([]Alias, 0, len(h.kinds))
	for i, k := range h.kinds {
		if x, ok := h.hs[i+1].(*droppable); ok && x.dead {
			continue
		}
		as = append(as, Alias{k, h.hs[i+1].Sum(nil)})
	}
	return d, as
}

// gitBlob is h of git's blob header for size bytes, then the bytes.
func gitBlob(h hash.Hash, size int64) hash.Hash {
	h.Write([]byte("blob " + strconv.FormatInt(size, 10) + "\x00"))
	return h
}

// blockHash is outer of the inner digests of each block bytes of its input: S3's multipart
// ETag (MD5 of MD5s, without its "-N") and Dropbox's content hash (SHA-256 of SHA-256s).
type blockHash struct {
	newHash func() hash.Hash
	block   int64
	// emptyBlock: an empty input is one empty block, as S3 counts parts; Dropbox has none.
	emptyBlock bool
	cur        hash.Hash
	n          int64 // bytes in cur
	sums       []byte
}

func newBlockHash(newHash func() hash.Hash, block int64, emptyBlock bool) *blockHash {
	return &blockHash{newHash: newHash, block: block, emptyBlock: emptyBlock, cur: newHash()}
}

func (b *blockHash) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if b.n == b.block {
			b.sums = b.cur.Sum(b.sums)
			b.cur.Reset()
			b.n = 0
		}
		k := min(int64(len(p)), b.block-b.n)
		b.cur.Write(p[:k])
		b.n += k
		p = p[k:]
	}
	return n, nil
}

func (b *blockHash) Sum(in []byte) []byte {
	h := b.newHash()
	h.Write(b.sums)
	if b.n > 0 || len(b.sums) == 0 && b.emptyBlock {
		h.Write(b.cur.Sum(nil))
	}
	return h.Sum(in)
}

func (b *blockHash) Reset()         { b.cur.Reset(); b.n = 0; b.sums = nil }
func (b *blockHash) Size() int      { return b.cur.Size() }
func (b *blockHash) BlockSize() int { return b.cur.BlockSize() }

func (b *blockHash) MarshalBinary() ([]byte, error) {
	cur, err := marshalHash(b.cur)
	if err != nil {
		return nil, err
	}
	out := binary.LittleEndian.AppendUint64(nil, uint64(b.n))
	out = binary.LittleEndian.AppendUint64(out, uint64(len(b.sums)))
	return append(append(out, b.sums...), cur...), nil
}

func (b *blockHash) UnmarshalBinary(p []byte) error {
	if len(p) < 16 {
		return errHashState
	}
	n, k := binary.LittleEndian.Uint64(p), binary.LittleEndian.Uint64(p[8:])
	p = p[16:]
	u, ok := b.cur.(encoding.BinaryUnmarshaler)
	if !ok || n > uint64(b.block) || k > uint64(len(p)) || k%uint64(b.cur.Size()) != 0 {
		return errHashState
	}
	b.n, b.sums = int64(n), slices.Clone(p[:k])
	return u.UnmarshalBinary(p[k:])
}

var errHashState = errors.New("reassemble: malformed hash state")

// crc32BZIP2 is CRC-32/BZIP2: CRC-32's polynomial, not reflected.
type crc32BZIP2 struct{ crc uint32 }

// bzip2Tables are for slicing by 8: byte-at-a-time ran at 0.4 GB/s, the slowest kind by far.
var bzip2Tables = func() (t [8][256]uint32) {
	for i := range t[0] {
		c := uint32(i) << 24
		for range 8 {
			if c&(1<<31) != 0 {
				c = c<<1 ^ 0x04c11db7
			} else {
				c <<= 1
			}
		}
		t[0][i] = c
	}
	for k := 1; k < 8; k++ {
		for i := range t[k] {
			c := t[k-1][i]
			t[k][i] = c<<8 ^ t[0][c>>24]
		}
	}
	return
}()

func (c *crc32BZIP2) Write(p []byte) (int, error) {
	t := &bzip2Tables
	crc := c.crc
	n := len(p)
	for ; len(p) >= 8; p = p[8:] {
		crc ^= binary.BigEndian.Uint32(p)
		crc = t[7][crc>>24] ^ t[6][byte(crc>>16)] ^ t[5][byte(crc>>8)] ^ t[4][byte(crc)] ^
			t[3][p[4]] ^ t[2][p[5]] ^ t[1][p[6]] ^ t[0][p[7]]
	}
	for _, b := range p {
		crc = crc<<8 ^ t[0][byte(crc>>24)^b]
	}
	c.crc = crc
	return n, nil
}

func (c *crc32BZIP2) Sum(in []byte) []byte { return binary.BigEndian.AppendUint32(in, ^c.crc) }
func (c *crc32BZIP2) Reset()               { c.crc = ^uint32(0) }
func (c *crc32BZIP2) Size() int            { return 4 }
func (c *crc32BZIP2) BlockSize() int       { return 1 }

func (c *crc32BZIP2) MarshalBinary() ([]byte, error) {
	return binary.LittleEndian.AppendUint32(nil, c.crc), nil
}

func (c *crc32BZIP2) UnmarshalBinary(p []byte) error {
	if len(p) != 4 {
		return errHashState
	}
	c.crc = binary.LittleEndian.Uint32(p)
	return nil
}

// xxh32 is XXH32 with seed 0, as LZ4 frames record it. No maintained Go package offers it
// alone; it is small enough to keep here, checked against the reference vectors.
type xxh32 struct {
	v     [4]uint32
	buf   [16]byte
	nbuf  int
	total uint64
}

const (
	xxp1 uint32 = 2654435761
	xxp2 uint32 = 2246822519
	xxp3 uint32 = 3266489917
	xxp4 uint32 = 668265263
	xxp5 uint32 = 374761393
)

func newXXH32() *xxh32 { x := &xxh32{}; x.Reset(); return x }

func (x *xxh32) Reset() {
	p1, p2 := xxp1, xxp2 // variables, so the seed's sums wrap
	*x = xxh32{v: [4]uint32{p1 + p2, p2, 0, -p1}}
}

func xxRound(v, in uint32) uint32 { return bits.RotateLeft32(v+in*xxp2, 13) * xxp1 }

func (x *xxh32) stripe(b []byte) {
	for i := range x.v {
		x.v[i] = xxRound(x.v[i], binary.LittleEndian.Uint32(b[4*i:]))
	}
}

func (x *xxh32) Write(p []byte) (int, error) {
	n := len(p)
	x.total += uint64(n)
	if x.nbuf > 0 {
		k := copy(x.buf[x.nbuf:], p)
		x.nbuf += k
		p = p[k:]
		if x.nbuf < 16 {
			return n, nil
		}
		x.stripe(x.buf[:])
		x.nbuf = 0
	}
	for ; len(p) >= 16; p = p[16:] {
		x.stripe(p)
	}
	x.nbuf = copy(x.buf[:], p)
	return n, nil
}

func (x *xxh32) Sum(in []byte) []byte {
	var h uint32
	if x.total >= 16 {
		h = bits.RotateLeft32(x.v[0], 1) + bits.RotateLeft32(x.v[1], 7) + bits.RotateLeft32(x.v[2], 12) + bits.RotateLeft32(x.v[3], 18)
	} else {
		h = x.v[2] + xxp5
	}
	h += uint32(x.total)
	p := x.buf[:x.nbuf]
	for ; len(p) >= 4; p = p[4:] {
		h = bits.RotateLeft32(h+binary.LittleEndian.Uint32(p)*xxp3, 17) * xxp4
	}
	for _, b := range p {
		h = bits.RotateLeft32(h+uint32(b)*xxp5, 11) * xxp1
	}
	h ^= h >> 15
	h *= xxp2
	h ^= h >> 13
	h *= xxp3
	h ^= h >> 16
	return binary.BigEndian.AppendUint32(in, h)
}

func (x *xxh32) Size() int      { return 4 }
func (x *xxh32) BlockSize() int { return 16 }

func (x *xxh32) MarshalBinary() ([]byte, error) {
	b := binary.LittleEndian.AppendUint64(nil, x.total)
	for _, v := range x.v {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	return append(b, x.buf[:x.nbuf]...), nil
}

func (x *xxh32) UnmarshalBinary(p []byte) error {
	if len(p) < 24 || uint64(len(p)-24) != binary.LittleEndian.Uint64(p)%16 {
		return errHashState
	}
	x.total = binary.LittleEndian.Uint64(p)
	for i := range x.v {
		x.v[i] = binary.LittleEndian.Uint32(p[8+4*i:])
	}
	x.nbuf = copy(x.buf[:], p[24:])
	return nil
}
