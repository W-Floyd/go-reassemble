// Package fattest makes FAT32 and exFAT volumes for tests, of 512-byte sectors.
package fattest

import (
	"encoding/binary"
	"slices"
	"strings"
	"unicode/utf16"
)

var le = binary.LittleEndian

const (
	sector = 512
	eoc    = 0xffffffff
)

// Junk fills what free clusters, and with Image.Slack the ends of files' last ones, still hold.
const Junk = 0xdd

type File struct {
	Name string // slash-separated; its directories are made
	Data []byte
	// Unwritten is how many of Data's last bytes exFAT says were never written.
	Unwritten int
}

type Image struct {
	ExFAT   bool
	Cluster int  // in sectors, 1 if 0
	Scatter bool // each file's clusters every other one, those between free, full of Junk
	Slack   bool // Junk after a file's end in its last cluster
	Files   []File
	Dirs    []string // empty ones
}

type volume struct {
	Image
	size int // of a cluster
	fat  []uint32
	heap []byte
	next int // cluster, less 2
}

// put stores data in clusters of its own, and gives the first.
func (v *volume) put(data []byte, scatter, slack bool) uint32 {
	if len(data) == 0 {
		return 0
	}
	first, last := v.next, -1
	for off := 0; off < len(data); off += v.size {
		at := v.heap[v.next*v.size:][:v.size]
		if n := copy(at, data[off:]); slack {
			for i := n; i < len(at); i++ {
				at[i] = Junk
			}
		}
		if last >= 0 {
			v.fat[last+2] = uint32(v.next + 2)
		}
		last = v.next
		v.next++
		if scatter {
			for i := range v.size {
				v.heap[v.next*v.size+i] = Junk
			}
			v.next++
		}
	}
	v.fat[last+2] = eoc
	return uint32(first + 2)
}

// Bytes is the volume, its files in the order they are listed, a directory's after it.
func (m Image) Bytes() []byte {
	v := volume{Image: m, size: sector * max(m.Cluster, 1)}
	n := 512
	for _, f := range m.Files {
		n += 2*(len(f.Data)/v.size+1) + 8
	}
	v.fat = make([]uint32, n+2)
	v.heap = make([]byte, n*v.size)
	v.fat[0], v.fat[1] = 0xfffffff8, eoc
	if m.ExFAT {
		return v.exfat(n)
	}
	return v.fat32(n)
}

func (v *volume) exfat(n int) []byte {
	bitmap := make([]byte, (n+7)/8)
	at := v.put(append(bitmap, 1), false, false) // the 1 makes it whole in the heap
	e := make([]byte, 32)
	e[0] = 0x81
	le.PutUint32(e[20:], at)
	le.PutUint64(e[24:], uint64(len(bitmap)))
	root := v.put(append(e, v.dir("")...), false, false)
	for c := range n {
		if v.fat[c+2] != 0 {
			v.heap[int(at-2)*v.size+c/8] |= 1 << (c % 8)
		}
	}
	const fatAt = 24
	fatLen := (4*len(v.fat) + sector - 1) / sector
	b := make([]byte, (fatAt+fatLen)*sector)
	copy(b, "\xeb\x76\x90EXFAT   ")
	le.PutUint64(b[72:], uint64(fatAt+fatLen+len(v.heap)/sector))
	le.PutUint32(b[80:], fatAt)
	le.PutUint32(b[84:], uint32(fatLen))
	le.PutUint32(b[88:], uint32(fatAt+fatLen))
	le.PutUint32(b[92:], uint32(n))
	le.PutUint32(b[96:], root)
	b[105], b[108], b[110] = 1, 9, 1
	for s := v.size / sector; s > 1; s >>= 1 {
		b[109]++
	}
	return v.finish(b, fatAt)
}

func (v *volume) fat32(n int) []byte {
	const fatAt = 32
	root := v.put(v.dir(""), false, false)
	fatLen := (4*len(v.fat) + sector - 1) / sector
	b := make([]byte, (fatAt+fatLen)*sector)
	copy(b, "\xeb\x58\x90TESTTEST")
	le.PutUint16(b[11:], sector)
	b[13] = byte(v.size / sector)
	le.PutUint16(b[14:], fatAt)
	b[16], b[21] = 1, 0xf8
	le.PutUint32(b[32:], uint32(fatAt+fatLen+len(v.heap)/sector))
	le.PutUint32(b[36:], uint32(fatLen))
	le.PutUint32(b[44:], root)
	return v.finish(b, fatAt)
}

func (v *volume) finish(b []byte, fatAt int) []byte {
	b[510], b[511] = 0x55, 0xaa
	for i, x := range v.fat {
		le.PutUint32(b[fatAt*sector+4*i:], x)
	}
	return append(b, v.heap...)
}

// dir stores what is in the directory named, a path ending in a slash or "", and gives its
// entries, padded so that they are never none.
func (v *volume) dir(at string) []byte {
	var b []byte
	var done []string
	entry := func(name string, dir bool, first uint32, size, valid int) {
		if v.ExFAT {
			b = append(b, exfatEntry(name, dir, first, size, valid, !v.Scatter)...)
		} else {
			b = append(b, fatEntry(name, dir, first, size, len(done))...)
		}
	}
	add := func(path string, f *File) {
		rest, ok := strings.CutPrefix(path, at)
		if !ok || rest == "" {
			return
		}
		name, _, sub := strings.Cut(rest, "/")
		if slices.Contains(done, name) {
			return
		}
		done = append(done, name)
		if f == nil || sub {
			d := v.dir(at + name + "/")
			d = append(d, make([]byte, v.size-(len(d)-1)%v.size-1)...)
			entry(name, true, v.put(d, false, false), len(d), len(d))
			return
		}
		entry(name, false, v.put(f.Data, v.Scatter, v.Slack), len(f.Data), len(f.Data)-f.Unwritten)
	}
	for i := range v.Files {
		add(v.Files[i].Name, &v.Files[i])
	}
	for _, d := range v.Dirs {
		add(d, nil)
	}
	return append(b, make([]byte, 32)...)
}

func pad(u []uint16, n int, with uint16) []uint16 {
	if len(u)%n != 0 {
		u = append(u, 0)
	}
	for len(u)%n != 0 {
		u = append(u, with)
	}
	return u
}

// fatEntry is the entries of a file, the nth of its directory: its long name, and a short one.
func fatEntry(name string, dir bool, first uint32, size, n int) []byte {
	e := make([]byte, 32)
	copy(e, "F       TST")
	for i := 7; n > 0; i-- {
		e[i] = '0' + byte(n%10)
		n /= 10
	}
	le.PutUint16(e[20:], uint16(first>>16))
	le.PutUint16(e[26:], uint16(first))
	if dir {
		e[11] = 0x10
	} else {
		le.PutUint32(e[28:], uint32(size))
	}
	var sum byte
	for _, c := range e[:11] {
		sum = sum>>1 | sum<<7
		sum += c
	}
	u := pad(utf16.Encode([]rune(name)), 13, 0xffff)
	var b []byte
	for i := len(u)/13 - 1; i >= 0; i-- {
		l := make([]byte, 32)
		l[0], l[11], l[13] = byte(i+1), 0x0f, sum
		if i == len(u)/13-1 {
			l[0] |= 0x40
		}
		for k, at := range [13]int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30} {
			le.PutUint16(l[at:], u[13*i+k])
		}
		b = append(b, l...)
	}
	return append(b, e...)
}

func exfatEntry(name string, dir bool, first uint32, size, valid int, contiguous bool) []byte {
	u := utf16.Encode([]rune(name))
	b := make([]byte, 64)
	b[0], b[32] = 0x85, 0xc0
	if dir {
		b[4] = 0x10
	}
	b[33], b[35] = 1, byte(len(u))
	if contiguous && first != 0 {
		b[33] = 3
	}
	le.PutUint64(b[40:], uint64(valid))
	le.PutUint32(b[52:], first)
	le.PutUint64(b[56:], uint64(size))
	for u = pad(u, 15, 0); len(u) > 0; u = u[15:] {
		b = append(b, 0xc1, 0)
		for _, x := range u[:15] {
			b = le.AppendUint16(b, x)
		}
	}
	b[1] = byte(len(b)/32 - 1)
	var sum uint16
	for i, c := range b {
		if i != 2 && i != 3 {
			sum = sum<<15 + sum>>1 + uint16(c)
		}
	}
	le.PutUint16(b[2:], sum)
	return b
}
