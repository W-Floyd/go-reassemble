package xz

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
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
		if n := (int64(le.Uint32(f[4:])) + 1) * 4; n <= int64(at-headerLen) && indexed(b[at-int(n):at], int64(at-headerLen)-n, nil) {
			return at + headerLen
		}
	}
}

// indexed reports whether x is an index of blocks that take size bytes, and tells block, if there
// is one, of each: how much of the stream it takes, and how much it says it holds.
func indexed(x []byte, size int64, block func(packed, plain uint64)) bool {
	if len(x) < 8 || x[0] != 0 || crc32.ChecksumIEEE(x[:len(x)-4]) != binary.LittleEndian.Uint32(x[len(x)-4:]) {
		return false
	}
	x = x[1 : len(x)-4]
	count, ok := number(&x)
	for ; ok && count > 0; count-- {
		var packed, plain uint64
		if packed, ok = number(&x); !ok || packed > uint64(size) {
			return false
		}
		if size -= int64((packed + 3) &^ 3); size < 0 {
			return false
		}
		if plain, ok = number(&x); ok && block != nil {
			block(packed, plain)
		}
	}
	return ok && size == 0
}

func number(b *[]byte) (uint64, bool) {
	v, n := binary.Uvarint(*b)
	if n <= 0 {
		return 0, false
	}
	*b = (*b)[n:]
	return v, true
}

// Shape is what a file's headers and indexes say of it, which decides the memory it takes.
type Shape struct {
	Plain  int64  // what it holds
	Dict   uint32 // the largest of its blocks' dictionaries
	Blocks int
}

// ShapeOf decodes nothing. It fails if b is not streams from start to end, or is past what xz@1
// makes.
func ShapeOf(b []byte) (Shape, error) {
	var s Shape
	for len(b) > 0 {
		n := StreamLen(b)
		if n == 0 {
			return s, errors.New("xz: not whole, or something else after it")
		}
		footer := b[n-headerLen : n]
		index := n - headerLen - (int(binary.LittleEndian.Uint32(footer[4:]))+1)*4
		at, ok := headerLen, true
		indexed(b[index:n-headerLen], int64(index-headerLen), func(packed, plain uint64) {
			dict, is := blockDict(b[at:index])
			if ok = ok && is && plain <= uint64(MaxPlain-s.Plain); ok {
				s.Plain, s.Dict, s.Blocks = s.Plain+int64(plain), max(s.Dict, dict), s.Blocks+1
			}
			at += int((packed + 3) &^ 3)
		})
		if !ok {
			return s, fmt.Errorf("xz: a block of no known kind, or over %d bytes in all", MaxPlain)
		}
		for b = b[n:]; len(b) >= 4 && string(b[:4]) == "\x00\x00\x00\x00"; {
			b = b[4:]
		}
	}
	if s.Dict > maxDict {
		return s, fmt.Errorf("xz: a dictionary of %d bytes, over %d", s.Dict, maxDict)
	}
	return s, nil
}

// blockDict is the dictionary that the header of the block at the start of b has.
func blockDict(b []byte) (uint32, bool) {
	if len(b) == 0 || b[0] == 0 || len(b) < (int(b[0])+1)*4 {
		return 0, false
	}
	h := b[2 : (int(b[0])+1)*4-4]
	for _, has := range []byte{0x40, 0x80} { // sizes
		if b[1]&has != 0 {
			if _, ok := number(&h); !ok {
				return 0, false
			}
		}
	}
	for last := int(b[1] & 3); last >= 0; last-- {
		id, ok := number(&h)
		n, is := number(&h)
		if !ok || !is || n > uint64(len(h)) {
			return 0, false
		}
		if last > 0 {
			h = h[n:]
			continue
		}
		if id != 0x21 || n != 1 || h[0] > 40 {
			return 0, false
		}
		if h[0] == 40 {
			return 1<<32 - 1, true
		}
		return (2 | uint32(h[0]&1)) << (h[0]/2 + 11), true
	}
	return 0, false
}
