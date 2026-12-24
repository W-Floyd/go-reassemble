package reassemble

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// TestAliasKinds checks every kind, and both identity hashes, against published check
// values ("123456789" for CRCs), or for the block hashes against their definition spelled
// out here; then that an aliasHasher fed in pieces around the size where hashing moves to
// goroutines gives what each kind gives alone.
func TestAliasKinds(t *testing.T) {
	const check = "123456789"
	nine := bytes.Repeat([]byte{7}, 9<<20)
	md5s := func(b []byte, part int) []byte {
		var cat []byte
		for len(b) > 0 {
			s := md5.Sum(b[:min(len(b), part)])
			cat, b = append(cat, s[:]...), b[min(len(b), part):]
		}
		s := md5.Sum(cat)
		return s[:]
	}
	sha256s := func(b []byte, block int) []byte {
		var cat []byte
		for len(b) > 0 {
			s := sha256.Sum256(b[:min(len(b), block)])
			cat, b = append(cat, s[:]...), b[min(len(b), block):]
		}
		s := sha256.Sum256(cat)
		return s[:]
	}
	emptyMD5 := md5.Sum(nil)
	emptyS3 := md5.Sum(emptyMD5[:]) // S3 counts an empty upload as one part
	tests := []struct {
		kind   DigestKind // or KindBLAKE3, or "sha256" for HashSHA256 as identity
		in     []byte
		want   string // hex, or as Alias.Format spells it
		format bool
	}{
		{KindBLAKE3, nil, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", false},
		{KindBLAKE3, []byte("abc"), "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85", false},
		{KindSHA256, []byte("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", false},
		{KindSHA1, []byte("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d", false},
		{KindMD5, []byte("abc"), "900150983cd24fb0d6963f7d28e17f72", false},
		{KindSHA512, []byte("abc"), "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", false},
		{KindGitSHA1, nil, "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391", false},
		{KindGitSHA1, []byte("hello world\n"), "3b18e512dba79e4c8300dd08aeb37f8e728b8dad", false},
		{KindGitSHA256, nil, "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813", false},
		{KindGitSHA256, []byte("hello world\n"), "0bd69098bd9b9cc5934a610ab65da429b525361147faa7b5b922919e9a23143d", false},
		{KindS3x8M, []byte("abc"), hex.EncodeToString(md5s([]byte("abc"), 8<<20)) + "-1", true},
		{KindS3x8M, nil, hex.EncodeToString(emptyS3[:]) + "-1", true},
		{KindS3x8M, nine, hex.EncodeToString(md5s(nine, 8<<20)) + "-2", true},
		{KindS3x16M, nine, hex.EncodeToString(md5s(nine, 16<<20)) + "-1", true},
		{KindS3x8M, nine[:8<<20], hex.EncodeToString(md5s(nine[:8<<20], 8<<20)) + "-1", true},
		{KindDropbox, nil, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", false},
		{KindDropbox, nine, hex.EncodeToString(sha256s(nine, 4<<20)), false},
		{KindCRC32, []byte(check), "cbf43926", false},
		{KindAdler32, []byte(check), "091e01de", false},
		{KindXXH64, nil, "ef46db3751d8e999", false},
		{KindXXH64, []byte("Nobody inspects the spammish repetition"), "fbcea83c8a378bf1", false},
		{KindXXH32, nil, "02cc5d05", false},
		{KindXXH32, []byte("abc"), "32d153ff", false},
		{KindXXH32, []byte(check), "937bad67", false},
		{KindXXH32, []byte("Nobody inspects the spammish repetition"), "e2293b2f", false},
		{KindXXH32, []byte("0123456789abcdef0123456789abcdefXYZ"), "16f9fa69", false},
		{KindCRC64, []byte(check), "995dc9bbdf1939fa", false},
		{KindCRC32BZIP2, []byte(check), "fc891918", false},
	}
	tested := map[DigestKind]bool{}
	for _, tt := range tests {
		var got []byte
		switch tt.kind {
		case KindBLAKE3:
			h := HashBLAKE3.Sum(tt.in)
			got = h[:]
		default:
			tested[tt.kind] = true
			h := aliasSpecs[tt.kind].new(int64(len(tt.in)))
			for p := tt.in; len(p) > 0; p = p[min(len(p), 1000003):] {
				h.Write(p[:min(len(p), 1000003)])
			}
			got = h.Sum(nil)
			if tt.kind == KindSHA256 {
				if id := HashSHA256.Sum(tt.in); !bytes.Equal(id[:], got) {
					t.Errorf("sha256 as identity: %x", id)
				}
			}
		}
		if as, err := HashBytes(tt.in, KindMD5, tt.kind); err != nil || len(as) != 2 || as[0].Kind != KindMD5 || as[1].Kind != tt.kind || !bytes.Equal(as[1].Digest, got) {
			t.Errorf("HashBytes of %d bytes, md5 and %s: %x, %v", len(tt.in), tt.kind, as, err)
		}
		s := hex.EncodeToString(got)
		if tt.format {
			s = Alias{tt.kind, got}.Format(int64(len(tt.in)))
		}
		if s != tt.want {
			t.Errorf("%s of %d bytes: %s, want %s", tt.kind, len(tt.in), s, tt.want)
		}
	}
	for _, k := range []DigestKind{"", "sha3", "BLAKE3"} {
		if as, err := HashBytes(nil, KindMD5, k); err == nil || as != nil {
			t.Errorf("HashBytes of kind %q: %v, %v", k, as, err)
		}
	}
	// CRC-32/BZIP2 by slicing against byte at a time, at every alignment.
	for n := range 40 {
		b := []byte(strings.Repeat("The quick brown fox jumps over the lazy dog", 2))[:n+20]
		crc := ^uint32(0)
		for _, c := range b {
			crc = crc<<8 ^ bzip2Tables[0][byte(crc>>24)^c]
		}
		h := aliasSpecs[KindCRC32BZIP2].new(0)
		h.Write(b[:n])
		h.Write(b[n:])
		if got := hex.EncodeToString(h.Sum(nil)); got != fmt.Sprintf("%08x", ^crc) {
			t.Errorf("crc32-bzip2 of %d bytes split at %d: %s, want %08x", len(b), n, got, ^crc)
		}
	}
	for _, k := range AllAliasKinds() {
		if !tested[k] {
			t.Errorf("%s has no check value", k)
		}
		if got := len(aliasSpecs[k].new(0).Sum(nil)); got != aliasSpecs[k].size {
			t.Errorf("%s: %d-byte digest, spec says %d", k, got, aliasSpecs[k].size)
		}
	}

	rnd := rand.New(rand.NewPCG(3, 4))
	data := make([]byte, 5*digestChunk+123)
	for i := range data {
		data[i] = byte(rnd.Uint32())
	}
	pieces := []struct {
		name   string
		size   int
		piece  int
		groups int // goroutines the hashes share; 0 is one each
		dropAt int // optional kinds are dropped before this byte is written; -1: never
	}{
		{"empty", 0, 1, 0, -1},
		{"small", 1000, 7, 0, -1},
		{"one chunk exactly", digestChunk, 32 << 10, 0, -1},
		{"just past one chunk", digestChunk + 1, 32 << 10, 0, -1},
		{"one write past the threshold", 3*digestChunk + 5, 3*digestChunk + 5, 0, -1},
		{"many chunks, odd pieces", len(data), 100_003, 0, -1},
		{"more chunks than in flight", len(data), 4096, 0, -1},
		{"many chunks, three goroutines", len(data), 100_003, 3, -1},
		{"many chunks, one goroutine", len(data), 100_003, 1, -1},
		{"small, optional dropped midway", 1000, 7, 0, 500},
		{"many chunks, optional dropped midway", len(data), 100_003, 0, len(data) / 2},
		{"three goroutines, optional dropped midway", len(data), 100_003, 3, len(data) / 2},
		{"optional dropped after the last write, its tail still gathered", len(data), 100_003, 0, len(data)},
	}
	for _, id := range []HashAlgo{HashBLAKE3, HashSHA256} {
		for _, tt := range pieces {
			t.Run(string(id)+"/"+tt.name, func(t *testing.T) {
				b := data[:tt.size]
				kinds := aliasKindsFor(id, AllAliasKinds())
				drop := &aliasDrop{optional: map[DigestKind]bool{}}
				for _, k := range kinds {
					drop.optional[k] = k != KindSHA256 && k != KindMD5 // some kept, some dropped
				}
				h := newAliasHasher(id, kinds, int64(len(b)), tt.groups, drop)
				at := 0
				for p := b; len(p) > 0; p = p[min(len(p), tt.piece):] {
					q := p[:min(len(p), tt.piece)]
					if at <= tt.dropAt && tt.dropAt < at+len(q) {
						h.Write(q[:tt.dropAt-at])
						drop.dropped.Store(true)
						q = q[tt.dropAt-at:]
						at = tt.dropAt
					}
					h.Write(q)
					at += len(q)
				}
				if tt.dropAt == len(b) {
					drop.dropped.Store(true)
				}
				d, as := h.Sum()
				if d != id.Digests(b) {
					t.Errorf("identity %+v", d)
				}
				// Every kind is summed, and right, but an optional one dropped before it took
				// every byte: before Sum, which hands it the tail gathered.
				got := map[DigestKind][]byte{}
				for _, a := range as {
					got[a.Kind] = a.Digest
				}
				for _, k := range kinds {
					cut := drop.optional[k] && tt.dropAt >= 0
					one := aliasSpecs[k].new(int64(len(b)))
					one.Write(b)
					if dg, ok := got[k]; ok == cut || ok && !bytes.Equal(dg, one.Sum(nil)) {
						t.Errorf("%s: %x, summed %v", k, dg, ok)
					}
				}
				if slices.Contains(kinds, DigestKind(id)) {
					t.Errorf("%s computed as an alias of itself", id)
				}
			})
		}
	}
}

func BenchmarkAliases(b *testing.B) {
	buf := make([]byte, 32<<10)
	b.SetBytes(64 << 20)
	for b.Loop() {
		h := newAliasHasher(HashBLAKE3, AllAliasKinds(), 64<<20, 0, nil)
		for range (64 << 20) / len(buf) {
			h.Write(buf)
		}
		h.Sum()
	}
}
func BenchmarkKinds(b *testing.B) {
	buf := make([]byte, 1<<20)
	for _, k := range AllAliasKinds() {
		b.Run(string(k), func(b *testing.B) {
			h := aliasSpecs[k].new(0)
			b.SetBytes(int64(len(buf)))
			for b.Loop() {
				h.Write(buf)
			}
		})
	}
	b.Run("blake3", func(b *testing.B) {
		h := HashBLAKE3.New()
		b.SetBytes(int64(len(buf)))
		for b.Loop() {
			h.Write(buf)
		}
	})
}
