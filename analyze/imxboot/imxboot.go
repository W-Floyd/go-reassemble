// Package imxboot decomposes what an i.MX boot ROM loads from a disk, as a splice@1 of the bootloader,
// the plugin that runs before it, if any, and what follows, each decomposed in turn: the image
// vector tables (IVT), which say where they are, stay in the recipe.
package imxboot

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "imxboot", Version: 1}

const (
	ivtLen    = 32
	dataLen   = 12
	maxPlugin = 1 << 20
	maxImage  = 64 << 20
)

// places are where the first table is: at 0x400 of a disk, as an image starts with the disk, with
// its first partition at sector 1, or with the table.
var places = []int{0x400, 0x200, 0}

var errIVT = errors.New("no image vector table")

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "parts analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	_, ok := find(head)
	return ok
}

func find(b []byte) (int, bool) {
	for _, at := range places {
		if isIVT(b, at) {
			return at, true
		}
	}
	return 0, false
}

// isIVT: a tag, the length, a version 4.x, and two reserved words.
func isIVT(b []byte, at int) bool {
	if len(b) < at+ivtLen {
		return false
	}
	b = b[at:]
	le := binary.LittleEndian
	return b[0] == 0xd1 && b[1] == 0 && b[2] == ivtLen && b[3]>>4 == 4 && le.Uint32(b[8:]) == 0 && le.Uint32(b[28:]) == 0 &&
		le.Uint32(b[4:]) != 0 && le.Uint32(b[16:]) != 0 && le.Uint32(b[20:]) != 0
}

// image is what a table has loaded, as offsets in the object.
type image struct {
	headers     int // where the table, and what it points to, end
	entry, end  int
	plugin      bool
	base        int64 // of the object, where the image's first address is from
	start, size uint32
}

// parse reads the table at at. Its addresses are of memory: those of the table's parts are relative to
// its own. One a plugin has loaded with it is not where its image will be, which then starts
// where the plugin's did, at base.
func parse(b []byte, at int, base int64) (m image, err error) {
	if !isIVT(b, at) {
		return m, errIVT
	}
	le := binary.LittleEndian
	entry, dcd, data, self := le.Uint32(b[at+4:]), le.Uint32(b[at+12:]), le.Uint32(b[at+16:]), le.Uint32(b[at+20:])
	near := func(addr uint32, n int) (int, error) {
		off := int64(at) + int64(addr) - int64(self)
		if off < int64(at+ivtLen) || off+int64(n) > int64(len(b)) {
			return 0, errIVT
		}
		return int(off), nil
	}
	d, err := near(data, dataLen)
	if err != nil {
		return m, err
	}
	m.start, m.size, m.plugin = le.Uint32(b[d:]), le.Uint32(b[d+4:]), le.Uint32(b[d+8:])&1 != 0
	m.headers = max(at+ivtLen, d+dataLen)
	if dcd != 0 {
		c, err := near(dcd, 4)
		if err != nil || b[c] != 0xd2 {
			return m, errIVT
		}
		m.headers = max(m.headers, c+int(binary.BigEndian.Uint16(b[c+1:])))
	}
	m.base = base
	if self >= m.start && self-m.start < m.size {
		m.base = int64(at) - int64(self-m.start)
	}
	if m.size > maxImage || entry < m.start || entry-m.start >= m.size {
		return m, errIVT
	}
	e, end := m.base+int64(entry-m.start), m.base+int64(m.size)
	if e < int64(m.headers) || e >= int64(len(b)) {
		return m, errIVT
	}
	m.entry, m.end = int(e), int(min(end, int64(len(b)))) // the image may be cut of its zeros
	return m, nil
}

func (Analyzer) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	b := make([]byte, min(obj.Size(), maxImage+0x400))
	if n, err := obj.ReadAt(b, 0); n < len(b) {
		return nil, err
	}
	at, ok := find(b)
	if !ok {
		return nil, errIVT
	}
	m, err := parse(b, at, 0)
	if err != nil {
		return nil, err
	}
	var s splice.Builder
	done := 0
	child := func(from, to int, h reassemble.Hint) {
		s.Literal(b[done:from])
		in := emit.ChildAsync(io.NewSectionReader(obj, int64(from), int64(to-from)), h)
		s.Entry(s.Pending(in, int64(to-from)), reassemble.Entry{Path: h.Path, Kind: h.Kind})
		done = to
	}
	if m.plugin {
		if m.end-at > maxPlugin {
			return nil, errors.New("a plugin of over 1 MiB")
		}
		// The plugin gives the boot ROM the bootloader's table, which is among its own bytes.
		next, found := image{}, false
		for o := at + ivtLen; o+ivtLen <= m.end && !found; o += 4 {
			n, err := parse(b, o, m.base)
			if found = err == nil && !n.plugin && n.entry >= m.end; found {
				next = n
			}
		}
		if !found {
			return nil, errors.New("a plugin, and no bootloader")
		}
		headers := m.headers
		if next.headers <= m.entry {
			headers = max(headers, next.headers)
		}
		from := first(b, headers, m.entry)
		child(from, max(last(b, from, m.end), m.entry+1), reassemble.Hint{Path: "plugin.bin"})
		next.headers = m.end
		m = next
	}
	from := first(b, m.headers, m.entry)
	child(from, max(last(b, from, m.end), m.entry+1), reassemble.Hint{Path: "bootloader.bin"})
	end := last(b, done, m.end)
	s.Literal(b[done:end])
	s.Zeros(int64(m.end - end))
	if rest := obj.Size() - int64(m.end); rest > reassemble.MaxInline {
		// Of no kind, to be looked into: a disk's kernel, or ROMs.
		h := reassemble.Hint{Path: "rest.bin", Synthetic: true}
		in := emit.ChildAsync(io.NewSectionReader(obj, int64(m.end), rest), h)
		s.Entry(s.Pending(in, rest), reassemble.Entry{Path: h.Path, Kind: h.Kind})
	} else {
		s.Literal(b[m.end:])
	}
	return s.Finish(emit)
}

// first is where code starts: at the entry, or at what there is before it.
func first(b []byte, from, entry int) int {
	p := b[from:entry]
	return entry - len(bytes.TrimLeft(p, "\x00"))
}

// last is the end of b[from:to] without the zeros it ends with, but for up to a word's.
func last(b []byte, from, to int) int {
	n := len(bytes.TrimRight(b[from:to], "\x00"))
	return min(from+(n+3)&^3, to)
}
