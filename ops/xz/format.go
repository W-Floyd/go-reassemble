package xz

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
)

const (
	// Magic starts every stream.
	Magic     = "\xfd7zXZ\x00"
	headerLen = 12 // of a stream's header, and of its footer
)

// IsHeader reports whether b starts with a stream's header, which has a checksum.
func IsHeader(b []byte) bool {
	return len(b) >= headerLen && bytes.HasPrefix(b, []byte(Magic)) && b[6] == 0 && b[7] < 16 &&
		crc32.ChecksumIEEE(b[6:8]) == binary.LittleEndian.Uint32(b[8:])
}

// StreamLen is the length of the stream at the start of b, of which more may follow, or 0 if none
// is there whole. It decodes nothing: what ends one is a footer, whose checksum is right, that
// leads back to an index of blocks that fill what is before it.
func StreamLen(b []byte) int {
	if !IsHeader(b) {
		return 0
	}
	le := binary.LittleEndian
	for at := headerLen; ; at += 4 { // where the footer starts
		i := bytes.Index(b[min(at+10, len(b)):], []byte("YZ"))
		if i < 0 {
			return 0
		}
		if at += i; at%4 != 0 {
			at -= at % 4 // the next at 4 more is past this one, and no further
			continue
		}
		f := b[at:]
		if !bytes.Equal(f[8:10], b[6:8]) || crc32.ChecksumIEEE(f[4:10]) != le.Uint32(f) {
			continue
		}
		if n := (int64(le.Uint32(f[4:])) + 1) * 4; n <= int64(at-headerLen) && indexed(b[at-int(n):at], int64(at-headerLen)-n) {
			return at + headerLen
		}
	}
}

// indexed reports whether x is an index of blocks that take size bytes.
func indexed(x []byte, size int64) bool {
	if len(x) < 8 || x[0] != 0 || crc32.ChecksumIEEE(x[:len(x)-4]) != binary.LittleEndian.Uint32(x[len(x)-4:]) {
		return false
	}
	x = x[1 : len(x)-4]
	number := func() (v uint64, ok bool) {
		v, n := binary.Uvarint(x)
		if n <= 0 {
			return 0, false
		}
		x = x[n:]
		return v, true
	}
	count, ok := number()
	for ; ok && count > 0; count-- {
		var packed uint64
		if packed, ok = number(); !ok || packed > uint64(size) {
			return false
		}
		if size -= int64((packed + 3) &^ 3); size < 0 {
			return false
		}
		_, ok = number() // of what it holds
	}
	return ok && size == 0
}
