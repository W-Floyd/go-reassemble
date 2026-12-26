package efd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// This file is the format alone, and imports nothing of this module.
//
// A package is a header, then sections, among bytes of no known meaning that nothing gives the
// length of: a section is found by its first bytes. A section that writes an image whole is a
// header, 5 bytes of LZMA settings and a raw LZMA stream, ended by its marker. The stream holds
// a table and the image:
//
//	n times: u32 0, u32 the length of a block of the image, all but the last blockLen
//	n times: u16 the block's index
//	u32 0

const (
	magic     = "RedBendEFDPackage\x00"
	version   = 5 // u32 at 0x14
	headerLen = 0x6c

	sectionLen = 160
	blockLen   = 16 << 20
	maxBlocks  = 4 << 10 // whose table op lzma@1 can hold
)

// sectionMagic starts every section's header: its versions and flags.
var sectionMagic = []byte{0, 0x10, 0x12, 0, 0, 0x20, 0x11, 0, 0, 0, 0, 0x80}

// parseHeader checks b, the start of a package of size bytes.
func parseHeader(b []byte, size int64) error {
	le := binary.LittleEndian
	switch {
	case len(b) < headerLen || !bytes.HasPrefix(b, []byte(magic)):
		return errors.New("efd: bad magic")
	case le.Uint32(b[0x14:]) != version:
		return fmt.Errorf("efd: version %d", le.Uint32(b[0x14:]))
	case int64(le.Uint32(b[0x1c:])) != size:
		return fmt.Errorf("efd: of %d bytes, says %d", size, le.Uint32(b[0x1c:]))
	}
	return nil
}

// parseSection gives the size of the image a section writes whole, from its header. It
// refuses the other kinds.
func parseSection(b []byte) (int64, error) {
	le := binary.LittleEndian
	if len(b) < sectionLen || !bytes.HasPrefix(b, sectionMagic) {
		return 0, errors.New("efd: no section")
	}
	blocks, size := int64(le.Uint32(b[44:])), le.Uint64(b[64:])
	switch {
	case le.Uint32(b[32:]) != 256<<10 || le.Uint32(b[40:]) != 1:
		return 0, errors.New("efd: a section of another kind")
	case blocks == 0 || blocks > maxBlocks || size == 0 || size > uint64(blocks*blockLen) || int64(size) <= (blocks-1)*blockLen:
		return 0, fmt.Errorf("efd: an image of %d bytes in %d blocks", size, blocks)
	}
	return int64(size), nil
}

// tableLen is the length of the table of an image of size bytes.
func tableLen(size int64) int { return int((size+blockLen-1)/blockLen)*10 + 4 }

// table is what must be before an image of size bytes in its stream.
func table(size int64) []byte {
	le, n := binary.LittleEndian, (size+blockLen-1)/blockLen
	b := make([]byte, 0, tableLen(size))
	for i := range n {
		b = le.AppendUint32(b, 0)
		b = le.AppendUint32(b, uint32(min(blockLen, size-i*blockLen)))
	}
	for i := range n {
		b = le.AppendUint16(b, uint16(i))
	}
	return le.AppendUint32(b, 0)
}

// sections finds the offset of every section's header in r, of size bytes.
func sections(r io.ReaderAt, size int64, each func() error) ([]int64, error) {
	var found []int64
	buf := make([]byte, 4<<20)
	for at := int64(headerLen); at < size; {
		if err := each(); err != nil {
			return nil, err
		}
		n, err := r.ReadAt(buf[:min(int64(len(buf)), size-at)], at)
		if err != nil && err != io.EOF {
			return nil, err
		}
		if n < len(sectionMagic) {
			break
		}
		for i := 0; ; {
			k := bytes.Index(buf[i:n], sectionMagic)
			if k < 0 {
				break
			}
			found = append(found, at+int64(i+k))
			i += k + 1
		}
		at += int64(n - len(sectionMagic) + 1)
	}
	return found, nil
}
