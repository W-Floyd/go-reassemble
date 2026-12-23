// Package qcdt decomposes QCDT device-tree tables (a dt partition, or the device-tree part of
// an older boot image; versions 1 to 3, with or without a model for each board) into their
// device trees, as a splice@1 of the trees and the table's own headers and padding.
package qcdt

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "qcdt", Version: 1}

const (
	magic     = "QCDT"
	headerLen = 12
	modelLen  = 32
	// treeHeader is a flattened device tree's, at its least (version 1).
	treeHeader = 28
	treeMagic  = 0xd00dfeed
	// maxEntries is far past any table seen: each names a board.
	maxEntries = 1 << 14
	// maxLiteral is how much may be in no tree, which is read at once: headers, padding, the rest of a partition.
	maxLiteral = 16 << 20
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "trees analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	t, err := parseHeader(head)
	return err == nil && t.end() <= size
}

// table is what a QCDT header says of the entries after it.
type table struct {
	n     int
	ids   int // the uint32s that say which board, before a tree's offset and size
	model bool
}

func (t table) entryLen() int {
	n := 4*t.ids + 8
	if t.model {
		n += modelLen
	}
	return n
}

func (t table) end() int64 { return headerLen + int64(t.n)*int64(t.entryLen()) }

func parseHeader(h []byte) (table, error) {
	if len(h) < headerLen || string(h[:4]) != magic {
		return table{}, errors.New("bad magic")
	}
	t := table{model: h[5] == 1}
	switch h[4] {
	case 1:
		t.ids = 3 // platform, variant, SoC revision
	case 2:
		t.ids = 4 // platform, variant, subtype, SoC revision
	case 3:
		t.ids = 8 // and four PMICs'
	}
	if t.ids == 0 || h[5] > 1 || t.model && h[4] != 3 || h[6] != 0 || h[7] != 0 {
		return table{}, fmt.Errorf("version % x", h[4:8])
	}
	n := binary.LittleEndian.Uint32(h[8:])
	if n == 0 || n > maxEntries {
		return table{}, fmt.Errorf("%d entries", n)
	}
	t.n = int(n)
	return t, nil
}

type tree struct {
	name      string
	off, size int64
}

// trees are the trees t's entries, e, point to, each once, in the order they lie. Boards that
// differ in a revision alone mostly share one, named by the first.
func (t table) trees(e []byte) []tree {
	le := binary.LittleEndian
	var out []tree
	seen, named := map[int64]bool{}, map[string]bool{}
	for i := range t.n {
		e := e[i*t.entryLen():][:t.entryLen()]
		off := int64(le.Uint32(e[4*t.ids:]))
		if seen[off] {
			continue
		}
		seen[off] = true
		ids := []uint32{le.Uint32(e), le.Uint32(e[4:])}
		if t.ids > 3 {
			ids = append(ids, le.Uint32(e[8:]))
		}
		name := ""
		if t.model {
			name = plain(e[4*t.ids+8:])
		}
		for _, id := range ids {
			name += fmt.Sprintf("-%x", id)
		}
		name = strings.TrimPrefix(name, "-")
		if named[name] {
			name += fmt.Sprintf("@%x", off)
		}
		named[name] = true
		out = append(out, tree{name: name + ".dtb", off: off})
	}
	slices.SortFunc(out, func(x, y tree) int { return cmp.Compare(x.off, y.off) })
	return out
}

// plain is a NUL-ended model as part of a file's name.
func plain(b []byte) string {
	b, _, _ = bytes.Cut(b, []byte{0})
	return strings.Map(func(r rune) rune {
		if r > ' ' && r <= '~' && r != '/' {
			return r
		}
		return '_'
	}, string(b))
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	h := make([]byte, min(size, headerLen))
	if _, err := obj.ReadAt(h, 0); err != nil && err != io.EOF {
		return nil, err
	}
	t, err := parseHeader(h)
	if err != nil {
		return nil, err
	}
	if t.end() > size {
		return nil, fmt.Errorf("%d entries run past the end", t.n)
	}
	e := make([]byte, t.end()-headerLen)
	if _, err := obj.ReadAt(e, headerLen); err != nil && err != io.EOF {
		return nil, err
	}
	trees := t.trees(e)
	// A tree's size is its own header's: the table's counts the padding to a page.
	end, loose := t.end(), size
	for i := range trees {
		f := &trees[i]
		if f.off < end || f.off+treeHeader > size {
			return nil, fmt.Errorf("%s at %d overlaps, or is past the end", f.name, f.off)
		}
		var fh [8]byte
		if _, err := obj.ReadAt(fh[:], f.off); err != nil && err != io.EOF {
			return nil, err
		}
		if f.size = int64(binary.BigEndian.Uint32(fh[4:])); binary.BigEndian.Uint32(fh[:]) != treeMagic || f.size < treeHeader {
			return nil, fmt.Errorf("%s: no device tree at %d", f.name, f.off)
		}
		if end = f.off + f.size; end > size {
			return nil, fmt.Errorf("%s runs past the end", f.name)
		}
		loose -= f.size
	}
	if loose > maxLiteral {
		return nil, fmt.Errorf("%d bytes in no tree", loose)
	}

	var b splice.Builder
	var done int64
	literal := func(end int64) error {
		p := make([]byte, end-done)
		if _, err := obj.ReadAt(p, done); err != nil && err != io.EOF {
			return err
		}
		b.Literal(p)
		done = end
		return nil
	}
	for _, f := range trees {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := literal(f.off); err != nil {
			return nil, err
		}
		in := emit.ChildAsync(io.NewSectionReader(obj, f.off, f.size), reassemble.Hint{Path: f.name})
		b.Entry(b.Pending(in, f.size), reassemble.Entry{Path: f.name})
		done = f.off + f.size
	}
	if err := literal(size); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}
