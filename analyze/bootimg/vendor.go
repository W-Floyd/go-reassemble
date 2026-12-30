package bootimg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	vendorMagic = "VNDRBOOT"
	vendorV3    = 2112 // the size of v3's header
	vendorV4    = 2128
	// maxTable is far past any ramdisk table: an entry takes 108 bytes.
	maxTable = 1 << 20
	// minEntry is what is read of a table's entry: size, offset, type and a name of 32 bytes.
	minEntry = 44
)

// vendorSections are those that h, the start of the vendor boot image obj, declares.
func vendorSections(obj io.ReaderAt, h []byte) ([]section, error) {
	if len(h) < vendorV3 {
		return nil, errors.New("header too short")
	}
	le := func(off int) int64 { return int64(binary.LittleEndian.Uint32(h[off:])) }
	ver, page, header := le(8), le(12), le(2096)
	switch {
	case ver != 3 && ver != 4:
		return nil, fmt.Errorf("version %d", ver)
	case page < 512 || page > 1<<16 || page&(page-1) != 0:
		return nil, fmt.Errorf("page size %d", page)
	case header < vendorV3 || ver == 4 && (header < vendorV4 || len(h) < vendorV4):
		return nil, fmt.Errorf("a header of %d bytes", header)
	}
	ramdisk := section{name: "ramdisk", size: le(24), off: align(header, page)}
	dtb := section{name: "dtb", size: le(2100), off: ramdisk.off + align(ramdisk.size, page)}
	if ver == 3 {
		return []section{ramdisk, dtb}, nil
	}
	table := section{size: le(2112), off: dtb.off + align(dtb.size, page)}
	config := section{name: "bootconfig", size: le(2124), off: table.off + align(table.size, page)}
	secs, err := ramdisks(obj, ramdisk, table, le(2116), le(2120))
	if err != nil {
		return nil, err
	}
	return append(secs, dtb, config), nil
}

// ramdisks are those that the table of n entries says the section all is made of, or all as one
// if they are not one after another in it.
func ramdisks(obj io.ReaderAt, all, table section, n, entry int64) ([]section, error) {
	whole := []section{all}
	if n < 2 || entry < minEntry || table.size > maxTable || n > table.size/entry {
		return whole, nil
	}
	b := make([]byte, n*entry)
	if _, err := obj.ReadAt(b, table.off); err != nil && err != io.EOF {
		return nil, err
	}
	var out []section
	names, end := map[string]bool{}, int64(0)
	for i := range n {
		e := b[i*entry:]
		size, off := int64(binary.LittleEndian.Uint32(e)), int64(binary.LittleEndian.Uint32(e[4:]))
		if off < end || off+size > all.size {
			return whole, nil
		}
		end = off + size
		name, _, _ := bytes.Cut(e[12:minEntry], []byte{0})
		s := section{name: "ramdisk-" + string(name), size: size, off: all.off + off}
		if !plain(name) || names[s.name] {
			s.name = fmt.Sprintf("ramdisk.%d", i)
		}
		names[s.name] = true
		out = append(out, s)
	}
	return out, nil
}

// plain reports whether name can be part of a file's name as it is.
func plain(name []byte) bool {
	for _, c := range name {
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return len(name) > 0
}
