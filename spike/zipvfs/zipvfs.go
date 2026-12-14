// Package zipvfs is a spike: read a SQLite ZIPVFS file (each database page compressed into
// a slot of its own) and account for every byte of it, to see whether an analyzer could
// split it into residue and per-page members. Written from
// https://www.sqlite.org/zipvfs/doc/trunk/www/fileformat.wiki.
package zipvfs

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
)

const (
	hdrSize  = 200
	slotHdr  = 6 // page number (31 bits), payload size (17 bits)
	mapEntry = 8
)

type Header struct {
	Algo          string // after "ZV-", e.g. "zlib"
	FreeSlot      int64  // first free slot (root of the free-slot b-tree)
	DataStart     int64
	DataEnd       int64
	GapStart      int64
	GapEnd        int64
	Size          int64 // of the decompressed database
	NFreeSlot     int64
	NFreeByte     int64
	NFreeFragment int64 // padding in used slots
	PageSize      int
	Version       int
}

func (h Header) Pages() int64 { return h.Size / int64(h.PageSize) }

// Entry is a page-map entry. Off is the slot's offset (its 6-byte header, not the image).
type Entry struct {
	Page   int64 // 1-based
	Off    int64
	Size   int // compressed image
	Unused int // padding after the image; 127 means "127 or more, see the slot"
}

// Slot is one slot of the data area, in file order.
type Slot struct {
	Off     int64
	Page    int64 // meaningless for a free slot
	Payload int   // bytes after the slot header
	Used    bool  // a page-map entry names it
	Size    int   // image size, if used
}

// Image is the compressed page in data, which Slot.Off indexes.
func (s Slot) Image(data []byte) []byte {
	o := s.Off + slotHdr
	return data[o : o+int64(s.Size)]
}

// Pad is what follows the image in a used slot, or the whole payload of a free one.
func (s Slot) Pad(data []byte) []byte {
	o := s.Off + slotHdr
	return data[o+int64(s.Size) : o+int64(s.Payload)]
}

type File struct {
	Header
	Entries []Entry
	Slots   []Slot
}

func be40(b []byte) int64 {
	return int64(b[0])<<32 | int64(binary.BigEndian.Uint32(b[1:]))
}

// Parse reads a whole ZIPVFS file held in memory.
func Parse(data []byte) (*File, error) {
	if len(data) < hdrSize || !bytes.HasPrefix(data, []byte("ZV-")) {
		return nil, errors.New("not a ZIPVFS file")
	}
	be := binary.BigEndian
	i64 := func(o int) int64 { return int64(be.Uint64(data[o:])) }
	h := Header{
		Algo:          string(bytes.TrimRight(data[3:16], "\x00")),
		FreeSlot:      i64(100),
		DataStart:     i64(108),
		DataEnd:       i64(116),
		GapStart:      i64(124),
		GapEnd:        i64(132),
		Size:          i64(140),
		NFreeSlot:     i64(148),
		NFreeByte:     i64(156),
		NFreeFragment: i64(164),
		PageSize:      int(be.Uint32(data[172:])),
		Version:       int(be.Uint32(data[176:])),
	}
	if h.PageSize < 512 || h.PageSize&(h.PageSize-1) != 0 || h.Size%int64(h.PageSize) != 0 {
		return nil, fmt.Errorf("page size %d, db size %d", h.PageSize, h.Size)
	}
	if h.DataEnd > int64(len(data)) || h.DataStart > h.DataEnd || hdrSize+h.Pages()*mapEntry > h.DataStart {
		return nil, fmt.Errorf("data area [%d,%d) in a %d byte file with %d pages", h.DataStart, h.DataEnd, len(data), h.Pages())
	}
	f := &File{Header: h}
	byOff := map[int64]Entry{}
	for p := range h.Pages() {
		v := be.Uint64(data[hdrSize+p*mapEntry:])
		e := Entry{Page: p + 1, Off: int64(v >> 24), Size: int(v >> 7 & 0x1ffff), Unused: int(v & 0x7f)}
		f.Entries = append(f.Entries, e)
		if e.Off != 0 {
			byOff[e.Off] = e
		}
	}
	for o := h.DataStart; o < h.DataEnd; {
		if h.GapEnd > h.GapStart && o == h.GapStart {
			o = h.GapEnd
			continue
		}
		if o+slotHdr > h.DataEnd {
			return nil, fmt.Errorf("slot header at %d runs past the data area", o)
		}
		v := uint64(be.Uint16(data[o:]))<<32 | uint64(be.Uint32(data[o+2:]))
		s := Slot{Off: o, Page: int64(v >> 17), Payload: int(v & 0x1ffff)}
		if e, ok := byOff[o]; ok {
			if e.Page != s.Page {
				return nil, fmt.Errorf("slot at %d says page %d, page map %d", o, s.Page, e.Page)
			}
			if e.Size > s.Payload || e.Unused < 127 && e.Size+e.Unused != s.Payload {
				return nil, fmt.Errorf("page %d: image %d + unused %d, slot payload %d", e.Page, e.Size, e.Unused, s.Payload)
			}
			s.Used, s.Size = true, e.Size
			delete(byOff, o)
		}
		f.Slots = append(f.Slots, s)
		o += slotHdr + int64(s.Payload)
	}
	if len(byOff) > 0 {
		return nil, fmt.Errorf("%d page-map entries name no slot", len(byOff))
	}
	return f, nil
}

// Inflate decompresses one page image. It fails unless the zlib stream is exactly the image
// and inflates to exactly one page.
func (f *File) Inflate(img []byte) ([]byte, error) {
	if f.Algo != "zlib" {
		return nil, fmt.Errorf("algorithm %q", f.Algo)
	}
	br := bytes.NewReader(img)
	zr, err := zlib.NewReader(br)
	if err != nil {
		return nil, err
	}
	page := make([]byte, f.PageSize+1)
	n, err := io.ReadFull(zr, page)
	if err != io.ErrUnexpectedEOF {
		return nil, fmt.Errorf("inflated %d bytes, want %d: %v", n, f.PageSize, err)
	}
	if n != f.PageSize {
		return nil, fmt.Errorf("inflated %d bytes, want %d", n, f.PageSize)
	}
	if br.Len() != 0 {
		return nil, fmt.Errorf("%d bytes after the zlib stream", br.Len())
	}
	return page[:n], nil
}

// Region is a run of the file and what it is.
type Region struct {
	Kind     string
	Off, Len int64
}

// Regions covers the file in order: headers, page map, slack, slots (split into slot header,
// image, padding; free slots whole), gap, trailer. It fails if they do not tile the file.
func (f *File) Regions(size int64) ([]Region, error) {
	var rs []Region
	add := func(kind string, off, n int64) {
		if n > 0 {
			rs = append(rs, Region{kind, off, n})
		}
	}
	mapEnd := hdrSize + f.Pages()*mapEntry
	add("header", 0, hdrSize)
	add("pagemap", hdrSize, mapEnd-hdrSize)
	add("slack", mapEnd, f.DataStart-mapEnd)
	for _, s := range f.Slots {
		if s.Off == f.GapEnd && f.GapEnd > f.GapStart {
			add("gap", f.GapStart, f.GapEnd-f.GapStart)
		}
		if s.Used {
			add("slothdr", s.Off, slotHdr)
			add("image", s.Off+slotHdr, int64(s.Size))
			add("padding", s.Off+slotHdr+int64(s.Size), int64(s.Payload-s.Size))
		} else {
			add("free", s.Off, slotHdr+int64(s.Payload))
		}
	}
	add("trailer", f.DataEnd, size-f.DataEnd)
	var o int64
	for _, r := range rs {
		if r.Off != o {
			return nil, fmt.Errorf("%s at %d, want %d", r.Kind, r.Off, o)
		}
		o += r.Len
	}
	if o != size {
		return nil, fmt.Errorf("regions end at %d of %d", o, size)
	}
	return rs, nil
}

// SortedByPage reports how many consecutive used slots, in file order, have increasing page
// numbers: all of them for a file written once in page order.
func (f *File) SortedByPage() (inOrder, used int) {
	prev := int64(-1)
	for _, s := range f.Slots {
		if !s.Used {
			continue
		}
		used++
		if s.Page > prev {
			inOrder++
		}
		prev = s.Page
	}
	return
}

// UsedSlots returns the used slots in page order.
func (f *File) UsedSlots() []Slot {
	var us []Slot
	for _, s := range f.Slots {
		if s.Used {
			us = append(us, s)
		}
	}
	slices.SortFunc(us, func(a, b Slot) int { return int(a.Page - b.Page) })
	return us
}
