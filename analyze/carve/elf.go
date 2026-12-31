package carve

import (
	"debug/elf"
	"encoding/binary"
)

// elfExtent is the length of the ELF file that b starts with: to the end of the
// last of its header tables, segments and sections, as nothing in it says more.
// ok is false if any of them is past b's end. The header is read here, not by
// elf.NewFile, which refuses files over what the extent does not need, such as
// section names.
func elfExtent(b []byte) (int64, string, bool) {
	if len(b) < elf.EI_NIDENT || b[elf.EI_VERSION] != byte(elf.EV_CURRENT) {
		return 0, "", false
	}
	var order binary.ByteOrder
	switch elf.Data(b[elf.EI_DATA]) {
	case elf.ELFDATA2LSB:
		order = binary.LittleEndian
	case elf.ELFDATA2MSB:
		order = binary.BigEndian
	default:
		return 0, "", false
	}
	var h elf.Header64
	var head, prog, sect int // the sizes of the header and of a table's entry
	var info int             // where a section's sh_info is
	switch elf.Class(b[elf.EI_CLASS]) {
	case elf.ELFCLASS64:
		if _, err := binary.Decode(b, order, &h); err != nil {
			return 0, "", false
		}
		head, prog, sect, info = 64, 56, 64, 44
	case elf.ELFCLASS32:
		var n elf.Header32
		if _, err := binary.Decode(b, order, &n); err != nil {
			return 0, "", false
		}
		h = elf.Header64{Type: n.Type, Version: n.Version, Phoff: uint64(n.Phoff), Shoff: uint64(n.Shoff),
			Ehsize: n.Ehsize, Phentsize: n.Phentsize, Phnum: n.Phnum, Shentsize: n.Shentsize, Shnum: n.Shnum}
		head, prog, sect, info = 52, 32, 40, 28
	default:
		return 0, "", false
	}
	if h.Type < uint16(elf.ET_REL) || h.Type > uint16(elf.ET_CORE) ||
		h.Version != uint32(elf.EV_CURRENT) || int(h.Ehsize) != head {
		return 0, "", false
	}

	size, end := uint64(len(b)), uint64(head)
	// cover extends the file over n bytes at off, if b has them.
	cover := func(off, n uint64) bool {
		if off > size || n > size-off {
			return false
		}
		end = max(end, off+n)
		return true
	}
	// table is the n entries of a header table at off.
	table := func(off, n uint64, entry int) ([]byte, bool) {
		if off < uint64(head) || n > size/uint64(entry) || !cover(off, n*uint64(entry)) {
			return nil, false
		}
		return b[off : off+n*uint64(entry)], true
	}
	// word is the address-sized field at at32 or at64 of a table's entry.
	word := func(e []byte, at32, at64 int) uint64 {
		if head == 64 {
			return order.Uint64(e[at64:])
		}
		return uint64(order.Uint32(e[at32:]))
	}

	phnum, shnum := uint64(h.Phnum), uint64(h.Shnum)
	if h.Shoff != 0 && (shnum == 0 || h.Phnum == 0xffff) {
		// Counts too large for the header are in the first section's.
		first, ok := table(h.Shoff, 1, sect)
		if !ok {
			return 0, "", false
		}
		if shnum == 0 {
			shnum = word(first, 20, 32)
		}
		if h.Phnum == 0xffff {
			phnum = uint64(order.Uint32(first[info:]))
		}
	}
	if phnum == 0 && shnum == 0 {
		return 0, "", false // a header alone is no file
	}
	if phnum > 0 {
		t, ok := table(h.Phoff, phnum, prog)
		if !ok || int(h.Phentsize) != prog {
			return 0, "", false
		}
		for ; len(t) > 0; t = t[prog:] {
			if n := word(t, 16, 32); n > 0 && !cover(word(t, 4, 8), n) {
				return 0, "", false
			}
		}
	}
	if shnum > 0 {
		t, ok := table(h.Shoff, shnum, sect)
		if !ok || int(h.Shentsize) != sect {
			return 0, "", false
		}
		for ; len(t) > 0; t = t[sect:] {
			switch elf.SectionType(order.Uint32(t[4:])) {
			case elf.SHT_NULL, elf.SHT_NOBITS: // no bytes in the file
				continue
			}
			if !cover(word(t, 16, 24), word(t, 20, 32)) {
				return 0, "", false
			}
		}
	}
	return int64(end), "elf", true
}
