// Package mbr reads the partition tables of a disk's first sector, and of those its logical
// partitions each come after.
package mbr

import "encoding/binary"

const (
	Sector  = 512
	tableAt = 446
)

// Entry is a partition of Count sectors. What Start counts from depends on the table.
type Entry struct {
	Type         byte
	Start, Count uint32
}

// Extended reports whether the entry is for what holds further tables.
func (e Entry) Extended() bool { return e.Type == 0x05 || e.Type == 0x0f || e.Type == 0x85 }

// Parse reads the table of a sector. A FAT volume's boot sector has the same signature, and
// what is then in place of the table may pass for one.
func Parse(b []byte) (t [4]Entry, ok bool) {
	if len(b) < Sector || b[510] != 0x55 || b[511] != 0xaa {
		return t, false
	}
	le := binary.LittleEndian
	for i := range t {
		e := b[tableAt+16*i:]
		if e[0] != 0 && e[0] != 0x80 {
			return t, false
		}
		t[i] = Entry{e[4], le.Uint32(e[8:]), le.Uint32(e[12:])}
	}
	return t, true
}

// ParseLogical reads a table that one logical partition comes after: an entry for it, and one
// for the next such table, or none.
func ParseLogical(b []byte) (part, next Entry, ok bool) {
	t, ok := Parse(b)
	if !ok || t[0].Count == 0 || t[0].Extended() || t[1] != (Entry{}) && !t[1].Extended() || t[2] != (Entry{}) || t[3] != (Entry{}) {
		return part, next, false
	}
	for _, c := range b[:tableAt] {
		if c != 0 {
			return part, next, false
		}
	}
	return t[0], t[1], true
}
