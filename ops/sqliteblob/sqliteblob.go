// Package sqliteblob is the sqliteblob@1 op: a SQLite database whose table rows carry zlib
// streams (https://www.sqlite.org/fileformat2.html), from the streams' plain text and the
// rest of the file. inputs: [blobs, skeleton]. params: the page size and reserved bytes, the
// zlib settings, the tables and columns whose values are made, and the cells kept whole.
//
// A made value is a blob column's: a uint32le plain size, then a zlib stream of that many
// bytes, which the settings compress back; and, optionally, a 16-byte blob column holding
// md5 of that whole value. A cell's values are made when the cell is eligible (its record
// header lies in the cell's local payload, the blob column holds a blob of more than 4
// bytes) and not listed in Raw.
//
// blobs is each made value's plain text, in walk order. The skeleton is every page of the
// file, the made bytes cut out (the size prefix stays: it says where a cell's plain text
// ends), in this order:
//
//   - each table's b-tree in params' order, depth first, children left to right: an interior
//     page whole; a leaf, then, for each of its cells with made values that overflows, in
//     cell order, its overflow pages in chain order;
//   - every other page, ascending, whole: page 1, the schema and index b-trees, the freelist,
//     pointer maps, overflow pages of cells kept whole.
//
// Walk order puts rows in key order, as their content is, and makes every page's length in
// the skeleton follow from the bytes before it: a leaf's cells say what was cut from it and
// which overflow pages follow, and those pages' share of the payload what was cut from them.
// Nothing else is cut, so free space, freeblocks and stale bytes stay as they were.
//
// Rebuilding plans the file from the skeleton, then compresses the values on every core and
// writes the pages in file order.
package sqliteblob

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"sync"

	"github.com/zeebo/blake3"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/zlib"
)

var ID = reassemble.OpID{Name: "sqliteblob", Version: 1}

// Table names a table b-tree and its made columns, counted from 0 in its records.
type Table struct {
	Root uint32 `json:"root"`
	Blob int    `json:"blob"` // uint32le plain size || zlib stream
	MD5  int    `json:"md5"`  // md5 of Blob's whole value; -1 for none
}

// Params: Raw lists the eligible cells kept whole, as (page, index in its cell pointer
// array), ascending.
type Params struct {
	zlib.Params
	PageSize int         `json:"pageSize"`
	Reserved int         `json:"reserved"`
	Tables   []Table     `json:"tables"`
	Raw      [][2]uint32 `json:"raw,omitempty"`
}

// Usable is a page's bytes less its reserved tail.
func (p Params) Usable() int { return p.PageSize - p.Reserved }

func parse(params json.RawMessage) (Params, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, err
	}
	return p, p.check()
}

func (p Params) check() error {
	z := p.Params
	switch {
	case p.PageSize < 512 || p.PageSize > 65536 || p.PageSize&(p.PageSize-1) != 0:
		return fmt.Errorf("page size %d", p.PageSize)
	case p.Reserved < 0 || p.Reserved > 255 || p.Usable() < 480:
		return fmt.Errorf("%d reserved bytes in %d-byte pages", p.Reserved, p.PageSize)
	case z.Level < 0 || z.Level > 9 || z.WindowBits < 8 || z.WindowBits > 15 || z.MemLevel < 1 || z.MemLevel > 9 || z.Strategy < 0 || z.Strategy > 4:
		return fmt.Errorf("zlib settings %+v", z)
	case len(p.Tables) == 0:
		return errors.New("no tables")
	}
	for _, t := range p.Tables {
		if t.Root < 2 || t.Blob < 0 || t.MD5 < -1 || t.MD5 == t.Blob {
			return fmt.Errorf("table %+v", t)
		}
	}
	if !slices.IsSortedFunc(p.Raw, cmpRaw) || len(slices.CompactFunc(slices.Clone(p.Raw), func(a, b [2]uint32) bool { return a == b })) != len(p.Raw) {
		return errors.New("raw cells not ascending")
	}
	return nil
}

func cmpRaw(a, b [2]uint32) int { return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1])) }

// RawSet is Raw as Walker.Raw takes it.
func RawSet(raw [][2]uint32) func(page uint32, cell int) bool {
	m := make(map[[2]uint32]bool, len(raw))
	for _, r := range raw {
		m[r] = true
	}
	return func(page uint32, cell int) bool { return len(m) > 0 && m[[2]uint32{page, uint32(cell)}] }
}

// Varint reads a SQLite varint, returning its length, 0 if b ends inside it.
func Varint(b []byte) (uint64, int) {
	var v uint64
	for i := range 8 {
		if i >= len(b) {
			return 0, 0
		}
		v = v<<7 | uint64(b[i]&0x7f)
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	if len(b) < 9 {
		return 0, 0
	}
	return v<<8 | uint64(b[8]), 9
}

// SerialSize is the bytes of a record value of serial type t; false for the reserved types.
func SerialSize(t uint64) (uint64, bool) {
	switch {
	case t <= 4:
		return t, true
	case t == 5:
		return 6, true
	case t == 6 || t == 7:
		return 8, true
	case t == 8 || t == 9:
		return 0, true
	case t >= 12:
		return (t - 12) / 2, true
	}
	return 0, false
}

// Local is how many of a table leaf cell's P payload bytes lie in the page, for usable
// size u; the rest are in overflow pages of u-4 bytes each.
func Local(p, u int) int {
	x := u - 35
	if p <= x {
		return p
	}
	m := (u-12)*32/255 - 23
	if k := m + (p-m)%(u-4); k <= x {
		return k
	}
	return m
}

// maxPayload bounds a cell's payload: SQLite's own limit on a row, past which a page is
// not one SQLite wrote.
const maxPayload = 1<<31 - 1

// Cell is a cell with made values. Offsets are into its payload but Head, the payload's in
// its leaf page.
type Cell struct {
	Index    int    // among made cells, in walk order
	Page     uint32 // its leaf
	Slot     int    // in the leaf's cell pointer array
	Head     int
	P, L     int // payload, and the part of it in the leaf
	Blob     int // the blob value's offset; its size prefix, then the stream
	BlobLen  int
	MD5      int      // the md5 value's offset, -1 for none
	Overflow []uint32 // walked
	Prefix   [4]byte  // the size prefix, read as the pages pass
}

// PlainSize is the size prefix: the stream's plain text's length.
func (c *Cell) PlainSize() int64 { return int64(binary.LittleEndian.Uint32(c.Prefix[:])) }

// Made are the payload ranges the op fills, ascending.
func (c *Cell) Made() [][2]int {
	m := [][2]int{{c.Blob + 4, c.Blob + c.BlobLen}}
	if c.MD5 >= 0 {
		m = append(m, [2]int{c.MD5, c.MD5 + md5.Size})
		if c.MD5 < c.Blob {
			m[0], m[1] = m[1], m[0]
		}
	}
	return m
}

// Overflows is how many overflow pages its payload takes.
func (c *Cell) Overflows(u int) int {
	if c.P <= c.L {
		return 0
	}
	return (c.P - c.L + u - 5) / (u - 4)
}

// record finds t's columns in a record, from b, the payload's first bytes (at least its
// header). It reports false for a cell whose values are not made: header not within b or
// local, malformed, or no blob of more than 4 bytes in the blob column.
func (t Table) record(b []byte, p, l int) (blob, blobLen, md5Off int, ok bool) {
	h, k := Varint(b)
	if k == 0 || h < uint64(k) || h > uint64(min(len(b), l, p)) {
		return 0, 0, 0, false
	}
	blob, md5Off = -1, -1
	off := h
	pos := k
	for col := 0; pos < int(h); col++ {
		st, n := Varint(b[pos:h])
		if n == 0 {
			return 0, 0, 0, false
		}
		pos += n
		sz, valid := SerialSize(st)
		if !valid || sz > uint64(p) {
			return 0, 0, 0, false
		}
		switch {
		case col == t.Blob && st >= 12 && st%2 == 0 && sz > 4:
			blob, blobLen = int(off), int(sz)
		case col == t.MD5 && st == 12+2*md5.Size:
			md5Off = int(off)
		}
		off += sz
	}
	if off != uint64(p) || blob < 0 {
		return 0, 0, 0, false
	}
	return blob, blobLen, md5Off, true
}

// Kind is what a walked page is.
type Kind uint8

const (
	Interior Kind = iota + 1
	Leaf
	Overflow
	Whole // not walked: copied as it is
)

// Cut is n bytes at Off in a page (as the file has it) of a made value: cell Cell's
// payload from Pay.
type Cut struct {
	Off, N int
	Cell   int
	Pay    int
}

// Visit is a walked page: Kept bytes of it are in the skeleton, the page less Cuts.
type Visit struct {
	Page  uint32
	Kind  Kind
	Kept  int
	Cuts  []Cut
	Table int
	Cell  int // a leaf's first made cell's index; an overflow page's cell's
	Seg   int // which of its cell's overflow pages
}

// Walker walks the tables' b-trees in skeleton order, reading pages from the file
// (Skeleton false) or from the skeleton (true), where each Read is at the bytes after the
// last page visited. It fails on any page not laid out as the format says.
type Walker struct {
	Params
	Pages    int64
	Skeleton bool
	Raw      func(page uint32, cell int) bool
	// Read reads page p: from a skeleton, up to a page of the bytes next, which may be
	// reused once Visit returns.
	Read  func(p uint32) ([]byte, error)
	Visit func(Visit) error
	// Cell is called for each made cell once its pages are visited.
	Cell func(*Cell) error

	visited []uint64
	cells   int
}

// Visited reports whether Walk visited page p.
func (w *Walker) Visited(p uint32) bool { return w.visited[(p-1)/64]&(1<<((p-1)%64)) != 0 }

// Cells is how many made cells Walk found.
func (w *Walker) Cells() int { return w.cells }

func (w *Walker) claim(p uint32) error {
	if p < 2 || int64(p) > w.Pages {
		return fmt.Errorf("sqliteblob: page %d of %d", p, w.Pages)
	}
	if w.Visited(p) {
		return fmt.Errorf("sqliteblob: page %d reached twice", p)
	}
	w.visited[(p-1)/64] |= 1 << ((p - 1) % 64)
	return nil
}

func (w *Walker) Walk() error {
	w.visited = make([]uint64, (w.Pages+63)/64)
	w.cells = 0
	if w.Raw == nil {
		w.Raw = func(uint32, int) bool { return false }
	}
	for ti, t := range w.Tables {
		if err := w.tree(ti, t.Root, 0); err != nil {
			return err
		}
	}
	return nil
}

func (w *Walker) tree(ti int, p uint32, depth int) error {
	if depth > 40 {
		return fmt.Errorf("sqliteblob: b-tree deeper than %d at page %d", depth, p)
	}
	if err := w.claim(p); err != nil {
		return err
	}
	b, err := w.Read(p)
	if err != nil {
		return err
	}
	if len(b) == 0 {
		return fmt.Errorf("sqliteblob: page %d: no bytes", p)
	}
	switch b[0] {
	case 0x05:
		kids, err := w.interior(b)
		if err != nil {
			return fmt.Errorf("sqliteblob: page %d: %w", p, err)
		}
		if err := w.Visit(Visit{Page: p, Kind: Interior, Kept: w.PageSize, Table: ti}); err != nil {
			return err
		}
		for _, k := range kids {
			if err := w.tree(ti, k, depth+1); err != nil {
				return err
			}
		}
		return nil
	case 0x0d:
		cells, cuts, kept, err := w.Leaf(ti, p, b, w.cells)
		if err != nil {
			return err
		}
		first := w.cells
		w.cells += len(cells)
		if err := w.Visit(Visit{Page: p, Kind: Leaf, Kept: kept, Cuts: cuts, Table: ti, Cell: first}); err != nil {
			return err
		}
		for _, c := range cells {
			if err := w.chain(ti, c); err != nil {
				return err
			}
			if w.Cell == nil {
				continue
			}
			if err := w.Cell(c); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("sqliteblob: page %d of a table b-tree has type %#x", p, b[0])
}

// interior reads an interior table page's children, left to right.
func (w *Walker) interior(b []byte) ([]uint32, error) {
	if len(b) < w.PageSize {
		return nil, errors.New("short page")
	}
	n := int(binary.BigEndian.Uint16(b[3:]))
	end := 12 + 2*n
	if end > w.Usable() {
		return nil, fmt.Errorf("%d cells", n)
	}
	kids := make([]uint32, 0, n+1)
	for i := range n {
		off := int(binary.BigEndian.Uint16(b[12+2*i:]))
		if off < end || off+4 > w.Usable() {
			return nil, fmt.Errorf("cell %d at %d", i, off)
		}
		kids = append(kids, binary.BigEndian.Uint32(b[off:]))
	}
	return append(kids, binary.BigEndian.Uint32(b[8:])), nil
}

// Leaf reads table ti's leaf page p from b, numbering its made cells from first: its made
// cells in cell order (each with its first overflow page), the cuts in page order, and the
// page's length in the skeleton.
func (w *Walker) Leaf(ti int, p uint32, b []byte, first int) ([]*Cell, []Cut, int, error) {
	t := w.Tables[ti]
	u := w.Usable()
	fail := func(format string, a ...any) ([]*Cell, []Cut, int, error) {
		return nil, nil, 0, fmt.Errorf("sqliteblob: page %d: "+format, append([]any{p}, a...)...)
	}
	if len(b) < 8 || b[0] != 0x0d {
		return fail("not a table leaf")
	}
	n := int(binary.BigEndian.Uint16(b[3:]))
	ptrEnd := 8 + 2*n
	if ptrEnd > len(b) || ptrEnd > u {
		return fail("%d cells", n)
	}
	order := make([]int, n)
	offs := make([]int, n)
	for i := range n {
		order[i], offs[i] = i, int(binary.BigEndian.Uint16(b[8+2*i:]))
	}
	slices.SortFunc(order, func(i, j int) int { return cmp.Compare(offs[i], offs[j]) })
	cells := make([]*Cell, n)
	local := make([][]Cut, n)
	cum, prev := 0, ptrEnd
	for _, i := range order {
		off := offs[i]
		if off < prev {
			return fail("cell %d at %d overlaps the bytes before it, to %d", i, off, prev)
		}
		pos := off
		if w.Skeleton {
			pos -= cum
		}
		if pos >= len(b) {
			return fail("cell %d past the page's bytes", i)
		}
		pl, k1 := Varint(b[pos:])
		_, k2 := Varint(b[pos+k1:])
		if k1 == 0 || k2 == 0 || pl > maxPayload {
			return fail("cell %d's header", i)
		}
		vl := k1 + k2
		P := int(pl)
		L := Local(P, u)
		head := off + vl
		end := head + L
		if P > L {
			end += 4
		}
		if end > u {
			return fail("cell %d runs to %d, past %d", i, end, u)
		}
		prev = end
		if w.Raw(p, i) {
			continue
		}
		lb := b[pos+vl : min(len(b), pos+vl+L)]
		blob, blobLen, md5Off, ok := t.record(lb, P, L)
		if !ok {
			continue
		}
		c := &Cell{Page: p, Slot: i, Head: head, P: P, L: L, Blob: blob, BlobLen: blobLen, MD5: md5Off}
		var cs []Cut
		cut := 0
		for _, m := range c.Made() {
			if lo, hi := m[0], min(m[1], L); lo < hi {
				cs = append(cs, Cut{Off: head + lo, N: hi - lo, Pay: lo})
				cut += hi - lo
			}
		}
		// Bytes kept in the skeleton sit before the cell's cuts at or past them.
		at := func(o int) int {
			if !w.Skeleton {
				return o
			}
			r := o - cum
			for _, x := range cs {
				if x.Off < o {
					r -= x.N
				}
			}
			return r
		}
		if P > L {
			o := at(head + L)
			if o+4 > len(b) {
				return fail("cell %d's overflow page number past the page's bytes", i)
			}
			c.Overflow = []uint32{binary.BigEndian.Uint32(b[o:])}
		}
		for x := c.Blob; x < min(c.Blob+4, L); x++ {
			o := at(head + x)
			if o >= len(b) {
				return fail("cell %d's size prefix past the page's bytes", i)
			}
			c.Prefix[x-c.Blob] = b[o]
		}
		cum += cut
		cells[i], local[i] = c, cs
	}
	kept := w.PageSize - cum
	if kept > len(b) {
		return fail("%d bytes, want %d", len(b), kept)
	}
	var made []*Cell
	for i, c := range cells {
		if c != nil {
			c.Index = first + len(made)
			made = append(made, c)
			for j := range local[i] {
				local[i][j].Cell = c.Index
			}
		}
	}
	var cuts []Cut
	for _, i := range order {
		cuts = append(cuts, local[i]...)
	}
	return made, cuts, kept, nil
}

// Segment is the payload range overflow page k of c holds.
func (w *Walker) Segment(c *Cell, k int) (s, e int) {
	s = c.L + k*(w.Usable()-4)
	return s, min(c.P, s+w.Usable()-4)
}

// OverflowCuts are the cuts in c's overflow page k.
func (w *Walker) OverflowCuts(c *Cell, k int) []Cut {
	s, e := w.Segment(c, k)
	var cuts []Cut
	for _, m := range c.Made() {
		if lo, hi := max(m[0], s), min(m[1], e); lo < hi {
			cuts = append(cuts, Cut{Off: 4 + lo - s, N: hi - lo, Cell: c.Index, Pay: lo})
		}
	}
	return cuts
}

// chain visits c's overflow pages.
func (w *Walker) chain(ti int, c *Cell) error {
	n := c.Overflows(w.Usable())
	if n == 0 {
		return nil
	}
	q := c.Overflow[0]
	c.Overflow = make([]uint32, 0, n)
	for k := range n {
		if err := w.claim(q); err != nil {
			return err
		}
		b, err := w.Read(q)
		if err != nil {
			return err
		}
		cuts := w.OverflowCuts(c, k)
		kept := w.PageSize
		for _, x := range cuts {
			kept -= x.N
		}
		if len(b) < kept {
			return fmt.Errorf("sqliteblob: overflow page %d: %d bytes, want %d", q, len(b), kept)
		}
		s, e := w.Segment(c, k)
		for x := max(c.Blob, s); x < min(c.Blob+4, e); x++ {
			o := 4 + x - s
			if w.Skeleton {
				for _, cu := range cuts {
					if cu.Off < 4+x-s {
						o -= cu.N
					}
				}
			}
			c.Prefix[x-c.Blob] = b[o]
		}
		c.Overflow = append(c.Overflow, q)
		next := binary.BigEndian.Uint32(b)
		if err := w.Visit(Visit{Page: q, Kind: Overflow, Kept: kept, Cuts: cuts, Table: ti, Cell: c.Index, Seg: k}); err != nil {
			return err
		}
		q = next
	}
	return nil
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Databases, the zlib data in their rows compressed again"
}

func (Op) RangeCost() string {
	return "the pages in it, each with every cell cut on it made whole; plan cached"
}

func (Op) Parallel() string { return "Build: pages written on every core" }

// Estimate: zlib -6 on every core of a small machine, over map rows that barely compress.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 300e6} }

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	if len(inputs) != 2 {
		return fmt.Errorf("want inputs [blobs, skeleton], got %d", len(inputs))
	}
	if size%int64(p.PageSize) != 0 {
		return fmt.Errorf("%d bytes is not a whole number of %d-byte pages", size, p.PageSize)
	}
	if inputs[1] > size {
		return fmt.Errorf("skeleton of %d bytes for a %d-byte file", inputs[1], size)
	}
	return nil
}

// page is where a page of the file is in the skeleton, and what it is.
type page struct {
	off   int64
	kind  Kind
	table uint16
	cell  int32 // see Visit
	seg   int32
}

// cell is a made cell as the plan keeps it.
type cell struct {
	plain       int64 // its plain text's offset in blobs
	size        uint32
	p, l        int32
	blob, blen  int32
	md5         int32
	first, last uint32 // pages
}

func (c *cell) Cell(i int) *Cell {
	x := &Cell{Index: i, P: int(c.p), L: int(c.l), Blob: int(c.blob), BlobLen: int(c.blen), MD5: int(c.md5)}
	binary.LittleEndian.PutUint32(x.Prefix[:], c.size)
	return x
}

type plan struct {
	w     *Walker
	pages []page
	cells []cell
	refs  []int32 // per cell, the pages with cuts of it
	plain int64   // blobs' length
}

// plan walks the skeleton.
func makePlan(p Params, skel io.ReaderAt, skelSize, size int64) (*plan, error) {
	n := size / int64(p.PageSize)
	if n >= 1<<32 {
		return nil, fmt.Errorf("%d pages", n)
	}
	pl := &plan{pages: make([]page, n)}
	var cursor int64
	buf := make([]byte, p.PageSize)
	w := &Walker{Params: p, Pages: n, Skeleton: true, Raw: RawSet(p.Raw)}
	w.Read = func(uint32) ([]byte, error) {
		k := min(int64(p.PageSize), skelSize-cursor)
		if k <= 0 {
			return nil, fmt.Errorf("sqliteblob: skeleton ends at %d, inside the walk", skelSize)
		}
		_, err := skel.ReadAt(buf[:k], cursor)
		return buf[:k], err
	}
	w.Visit = func(v Visit) error {
		pl.pages[v.Page-1] = page{off: cursor, kind: v.Kind, table: uint16(v.Table), cell: int32(v.Cell), seg: int32(v.Seg)}
		cursor += int64(v.Kept)
		last := -1
		for _, x := range v.Cuts {
			if x.Cell == last {
				continue
			}
			last = x.Cell
			if x.Cell >= len(pl.refs) {
				pl.refs = append(pl.refs, make([]int32, x.Cell+1-len(pl.refs))...)
			}
			pl.refs[x.Cell]++
		}
		return nil
	}
	w.Cell = func(c *Cell) error {
		x := cell{plain: pl.plain, size: uint32(c.PlainSize()), p: int32(c.P), l: int32(c.L), blob: int32(c.Blob), blen: int32(c.BlobLen), md5: int32(c.MD5), first: c.Page, last: c.Page}
		for _, q := range c.Overflow {
			x.first, x.last = min(x.first, q), max(x.last, q)
		}
		pl.plain += c.PlainSize()
		pl.cells = append(pl.cells, x)
		return nil
	}
	if err := w.Walk(); err != nil {
		return nil, err
	}
	for i := range pl.pages {
		if !w.Visited(uint32(i + 1)) {
			pl.pages[i] = page{off: cursor, kind: Whole}
			cursor += int64(p.PageSize)
		}
	}
	if cursor != skelSize {
		return nil, fmt.Errorf("sqliteblob: the layout uses %d of the skeleton's %d bytes", cursor, skelSize)
	}
	pl.w = w
	return pl, nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	skel, err := inputs[1].ReaderAt()
	if err != nil {
		return err
	}
	pl, err := makePlan(p, skel, inputs[1].Size(), size)
	if err != nil {
		return err
	}
	if pl.plain != inputs[0].Size() {
		return fmt.Errorf("sqliteblob: the cells' plain text is %d bytes, blobs %d", pl.plain, inputs[0].Size())
	}
	plain, err := inputs[0].ReaderAt()
	if err != nil {
		return err
	}
	return pl.write(ctx, w, skel, inputs[1].Size(), plain)
}

// Compressor makes cells' streams as Build does: an analyzer that compares its output with
// the streams has proved Build's.
type Compressor struct{ d *zlib.Deflater }

func NewCompressor(zp zlib.Params) (*Compressor, error) {
	d, err := zlib.NewDeflater(zp)
	return &Compressor{d}, err
}

// Compress appends plain's stream to dst.
func (c *Compressor) Compress(dst, plain []byte) ([]byte, error) {
	return c.d.Deflate(context.Background(), dst, plain)
}

// CompressEach appends the streams of plain texts lying end to end in src, the ith ending at
// ends[i], to dst end to end, returning where each ends: as Compress does each, in one call.
func (c *Compressor) CompressEach(dst, src []byte, ends []int64) ([]byte, []int64, error) {
	return c.d.DeflateEach(dst, src, ends)
}

func (c *Compressor) Close() { c.d.Close() }

// made is a cell's values, compressed.
type made struct {
	md5    [md5.Size]byte
	stream []byte
}

func (m *made) bytes(c *cell, x Cut) ([]byte, error) {
	if c.md5 >= 0 && x.Pay >= int(c.md5) && x.Pay < int(c.md5)+md5.Size {
		o := x.Pay - int(c.md5)
		if o+x.N > md5.Size {
			return nil, errors.New("sqliteblob: cut past the md5 value")
		}
		return m.md5[o : o+x.N], nil
	}
	o := x.Pay - int(c.blob) - 4
	if o < 0 || o+x.N > len(m.stream) {
		return nil, errors.New("sqliteblob: cut outside the stream")
	}
	return m.stream[o : o+x.N], nil
}

// cuts reads page p's kept bytes, n of them, from skel into kept, and finds its cuts.
func (pl *plan) cuts(p uint32, pg page, skel io.ReaderAt, skelSize int64, kept []byte) (cuts []Cut, n int, err error) {
	n = pl.w.PageSize
	switch pg.kind {
	case Leaf:
		k := min(int64(n), skelSize-pg.off)
		if _, err := skel.ReadAt(kept[:k], pg.off); err != nil {
			return nil, 0, err
		}
		if _, cuts, n, err = pl.w.Leaf(int(pg.table), p, kept[:k], int(pg.cell)); err != nil {
			return nil, 0, err
		}
	case Overflow:
		c := &pl.cells[pg.cell]
		cuts = pl.w.OverflowCuts(c.Cell(int(pg.cell)), int(pg.seg))
		for _, x := range cuts {
			n -= x.N
		}
	}
	if _, err := skel.ReadAt(kept[:n], pg.off); err != nil {
		return nil, 0, err
	}
	return cuts, n, nil
}

// Proof is a made cell's values as an analyzer found them in the file, in walk order.
type Proof struct {
	Size   uint32   // its plain text's length
	Stream [32]byte // blake3 of its zlib stream: checked in the same process, never stored
	MD5    [md5.Size]byte
}

// Prove checks that Build writes obj from p, skel and blobs of blobsSize whose cells' plain
// text compresses, as Build compresses it, to the streams proofs name: it lays obj out as
// Build does, but each cell's compression stands in by the bytes obj holds where Build
// would write it, which must hash to the cell's proof; every other byte must be obj's.
func Prove(ctx context.Context, p Params, skel io.ReaderAt, skelSize, blobsSize int64, obj io.ReaderAt, size int64, proofs []Proof) error {
	pl, err := makePlan(p, skel, skelSize, size)
	if err != nil {
		return err
	}
	if pl.plain != blobsSize || len(pl.cells) != len(proofs) {
		return fmt.Errorf("sqliteblob: %d cells of %d bytes of plain text, proved %d of %d", len(pl.cells), pl.plain, len(proofs), blobsSize)
	}
	ps := pl.w.PageSize
	held := map[int32]*made{}
	var open, closed []int32 // cells in order of first page, of last
	for i := range pl.cells {
		if pl.cells[i].size != proofs[i].Size {
			return fmt.Errorf("sqliteblob: cell %d's plain text is %d bytes, proved %d", i, pl.cells[i].size, proofs[i].Size)
		}
		open = append(open, int32(i))
	}
	closed = slices.Clone(open)
	slices.SortStableFunc(open, func(a, b int32) int { return cmp.Compare(pl.cells[a].first, pl.cells[b].first) })
	slices.SortStableFunc(closed, func(a, b int32) int { return cmp.Compare(pl.cells[a].last, pl.cells[b].last) })
	br := bufio.NewReaderSize(io.NewSectionReader(obj, 0, size), 1<<20)
	kept := make([]byte, ps)
	file := make([]byte, ps)
	for i, pg := range pl.pages {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := uint32(i + 1)
		for len(open) > 0 && pl.cells[open[0]].first <= p {
			c := &pl.cells[open[0]]
			held[open[0]] = &made{stream: make([]byte, c.blen-4)}
			open = open[1:]
		}
		if _, err := io.ReadFull(br, file); err != nil {
			return err
		}
		cuts, n, err := pl.cuts(p, pg, skel, skelSize, kept)
		if err != nil {
			return err
		}
		var sp, op int
		for _, x := range cuts {
			k := x.Off - op
			if !bytes.Equal(file[op:op+k], kept[sp:sp+k]) {
				return fmt.Errorf("sqliteblob: page %d laid out otherwise before %d", p, x.Off)
			}
			op, sp = op+k, sp+k
			m := held[int32(x.Cell)]
			if m == nil {
				return fmt.Errorf("sqliteblob: page %d: cell %d not open", p, x.Cell)
			}
			b, err := m.bytes(&pl.cells[x.Cell], x)
			if err != nil {
				return err
			}
			op += copy(b, file[op:op+x.N])
		}
		if op+n-sp != ps || !bytes.Equal(file[op:], kept[sp:n]) {
			return fmt.Errorf("sqliteblob: page %d laid out otherwise", p)
		}
		for len(closed) > 0 && pl.cells[closed[0]].last <= p {
			ci := closed[0]
			m, c := held[ci], &pl.cells[ci]
			if blake3.Sum256(m.stream) != proofs[ci].Stream || c.md5 >= 0 && m.md5 != proofs[ci].MD5 {
				return fmt.Errorf("sqliteblob: cell %d is not the stream proved", ci)
			}
			delete(held, ci)
			closed = closed[1:]
		}
	}
	if len(held) != 0 || len(open) != 0 {
		return errors.New("sqliteblob: cells left over")
	}
	return nil
}

// makeEach compresses cells cis' plain text, read from plain, in one call, and makes their
// md5s.
func (pl *plan) makeEach(z *Compressor, buf *[]byte, cis []int32, plain io.ReaderAt) ([]*made, error) {
	n := 0
	for _, ci := range cis {
		n += int(pl.cells[ci].size)
	}
	*buf = slices.Grow((*buf)[:0], n)[:n]
	// Cells next to each other in blobs are read in one call: a call each, from a delta's
	// scratch file, was two thirds of rebuilding a 580 MB database.
	ends := make([]int64, len(cis))
	at, run, from := 0, 0, int64(0) // run: where the read pending starts in buf, from in blobs
	for i, ci := range cis {
		c := &pl.cells[ci]
		if at > run && c.plain != from+int64(at-run) {
			if _, err := plain.ReadAt((*buf)[run:at], from); err != nil {
				return nil, err
			}
			run = at
		}
		if at == run {
			from = c.plain
		}
		at += int(c.size)
		ends[i] = int64(at)
	}
	if at > run {
		if _, err := plain.ReadAt((*buf)[run:at], from); err != nil {
			return nil, err
		}
	}
	out, outs, err := z.CompressEach(nil, *buf, ends)
	if err != nil {
		return nil, err
	}
	ms := make([]*made, len(cis))
	var prev int64
	for i, ci := range cis {
		c := &pl.cells[ci]
		stream := out[prev:outs[i]:outs[i]]
		prev = outs[i]
		if len(stream) != int(c.blen)-4 {
			return nil, fmt.Errorf("cell %d compresses to %d bytes, holds %d", ci, len(stream), c.blen-4)
		}
		m := &made{stream: stream}
		if c.md5 >= 0 {
			h := md5.New()
			h.Write(binary.LittleEndian.AppendUint32(nil, c.size))
			h.Write(stream)
			h.Sum(m.md5[:0])
		}
		ms[i] = m
	}
	return ms, nil
}

// page writes page p into out from its kept bytes, read into kept, and its cells' values,
// which get gives.
func (pl *plan) page(p uint32, pg page, skel io.ReaderAt, skelSize int64, kept, out []byte, get func(int32) *made) error {
	cuts, n, err := pl.cuts(p, pg, skel, skelSize, kept)
	if err != nil {
		return err
	}
	return pl.assemble(p, cuts, kept[:n], out, get)
}

// assemble writes page p into out from its kept bytes and its cuts' values.
func (pl *plan) assemble(p uint32, cuts []Cut, kept, out []byte, get func(int32) *made) error {
	var sp, op int
	for _, x := range cuts {
		k := x.Off - op
		copy(out[op:], kept[sp:sp+k])
		op, sp = op+k, sp+k
		m := get(int32(x.Cell))
		if m == nil {
			return fmt.Errorf("sqliteblob: page %d: cell %d not compressed", p, x.Cell)
		}
		b, err := m.bytes(&pl.cells[x.Cell], x)
		if err != nil {
			return err
		}
		op += copy(out[op:], b)
	}
	if op+len(kept)-sp != len(out) {
		return fmt.Errorf("sqliteblob: page %d rebuilds to %d bytes", p, op+len(kept)-sp)
	}
	copy(out[op:], kept[sp:])
	return nil
}

// write writes the file, page after page, compressing cells on every core in the order
// their first pages come, a window of them ahead of the writer; a cell is held from its
// first page to its last.
func (pl *plan) write(ctx context.Context, w io.Writer, skel io.ReaderAt, skelSize int64, plain io.ReaderAt) error {
	ps := pl.w.PageSize
	order := make([]int32, len(pl.cells))
	for i := range order {
		order[i] = int32(i)
	}
	byLast := slices.Clone(order)
	slices.SortStableFunc(order, func(a, b int32) int { return cmp.Compare(pl.cells[a].first, pl.cells[b].first) })
	slices.SortStableFunc(byLast, func(a, b int32) int { return cmp.Compare(pl.cells[a].last, pl.cells[b].last) })

	// Cells go to workers in batches, of about a page's worth each: one each, the
	// handoffs cost more than compressing a typical small cell.
	type result struct {
		ms  []*made
		err error
	}
	type job struct {
		cells []int32
		out   chan result
	}
	workers := runtime.GOMAXPROCS(0)
	window := make(chan *job, 16*workers)
	jobs := make(chan *job, 16*workers)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	zp := pl.w.Params.Params
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			z, zerr := NewCompressor(zp)
			if zerr == nil {
				defer z.Close()
			}
			var buf []byte
			for j := range jobs {
				r := result{err: zerr}
				if r.err == nil {
					r.ms, r.err = pl.makeEach(z, &buf, j.cells, plain)
				}
				j.out <- r
			}
		})
	}
	go func() {
		defer close(jobs)
		defer close(window)
		for i := 0; i < len(order); {
			j := &job{out: make(chan result, 1)}
			for n := 0; i < len(order) && n < 32<<10 && len(j.cells) < 256; i++ {
				j.cells = append(j.cells, order[i])
				n += int(pl.cells[order[i]].size)
			}
			select {
			case window <- j:
			case <-ctx.Done():
				return
			}
			jobs <- j
		}
	}()
	defer wg.Wait()
	defer cancel()

	held := map[int32]*made{}
	next, freed := 0, 0
	kept := make([]byte, ps)
	out := make([]byte, ps)
	for i, pg := range pl.pages {
		p := uint32(i + 1)
		for next < len(order) && pl.cells[order[next]].first <= p {
			j, ok := <-window
			if !ok {
				return ctx.Err()
			}
			r := <-j.out
			if r.err != nil {
				return fmt.Errorf("sqliteblob: %w", r.err)
			}
			for k, ci := range j.cells {
				held[ci] = r.ms[k]
			}
			next += len(j.cells)
		}
		if err := pl.page(p, pg, skel, skelSize, kept, out, func(ci int32) *made { return held[ci] }); err != nil {
			return err
		}
		if _, err := w.Write(out); err != nil {
			return err
		}
		for freed < len(byLast) && pl.cells[byLast[freed]].last <= p {
			delete(held, byLast[freed])
			freed++
		}
	}
	if len(held) != 0 || next != len(order) {
		return errors.New("sqliteblob: cells left over")
	}
	return nil
}

// ReaderAt serves the database page by page, as a zipvfs file rebuilt from it reads it:
// each page is made when read, a cell compressed on the first read of a page it lies in and
// dropped after the last, so nothing is written whole.
func (Op) ReaderAt(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64) (io.ReaderAt, func() error, error) {
	p, err := parse(params)
	if err != nil {
		return nil, nil, err
	}
	skel, err := inputs[1].ReaderAt()
	if err != nil {
		return nil, nil, err
	}
	cache, _ := reassemble.CacheOf(env)
	pl, err := planOf(cache, p, skel, inputs[1].Size(), size)
	if err != nil {
		return nil, nil, err
	}
	if pl.plain != inputs[0].Size() {
		return nil, nil, fmt.Errorf("sqliteblob: the cells' plain text is %d bytes, blobs %d", pl.plain, inputs[0].Size())
	}
	plain, err := inputs[0].ReaderAt()
	if err != nil {
		return nil, nil, err
	}
	// zs keeps the compressors made, one per page being made at once.
	r := &random{ctx: ctx, pl: pl, skel: skel, skelSize: inputs[1].Size(), plain: plain, size: size, cells: map[int32]*entry{}, zs: make(chan *Compressor, 1024)}
	return r, r.release, nil
}

type random struct {
	ctx      context.Context
	pl       *plan
	skel     io.ReaderAt
	skelSize int64
	plain    io.ReaderAt
	size     int64
	zs       chan *Compressor // idle ones

	mu    sync.Mutex
	cells map[int32]*entry
}

// entry is a cell being compressed, by the page that opened it, or held, until left pages
// with cuts of it are made.
type entry struct {
	done chan struct{} // closed once m or err is set
	m    *made
	err  error
	ci   int32
	left int32
}

func (r *random) ReadAt(b []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("sqliteblob: negative offset")
	}
	ps := int64(r.pl.w.PageSize)
	kept := make([]byte, ps)
	page := make([]byte, ps)
	n := 0
	for n < len(b) && off+int64(n) < r.size {
		if err := r.ctx.Err(); err != nil {
			return n, err
		}
		at := off + int64(n)
		i := at / ps
		dst := page
		if at%ps == 0 && int64(len(b)-n) >= ps {
			dst = b[n : n+int(ps)] // a whole page: made in place
		}
		if err := r.page(uint32(i+1), kept, dst); err != nil {
			return n, err
		}
		if &dst[0] == &page[0] {
			copy(b[n:], page[at%ps:])
		}
		n += int(min(ps-at%ps, int64(len(b)-n)))
	}
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}

func (r *random) page(p uint32, kept, out []byte) error {
	cuts, n, err := r.pl.cuts(p, r.pl.pages[p-1], r.skel, r.skelSize, kept)
	if err != nil {
		return err
	}
	if len(cuts) == 0 {
		return r.pl.assemble(p, nil, kept[:n], out, nil)
	}
	// One lock and one compression call a page: one each per cell cost more than
	// compressing a typical small cell.
	es := make(map[int32]*entry, 8)
	var mine []*entry // opened here, so compressed here: the rest by the pages that opened them
	r.mu.Lock()
	for _, x := range cuts {
		ci := int32(x.Cell)
		if es[ci] != nil {
			continue
		}
		e := r.cells[ci]
		if e == nil {
			e = &entry{done: make(chan struct{}), ci: ci, left: r.pl.refs[ci]}
			r.cells[ci] = e
			mine = append(mine, e)
		}
		es[ci] = e
	}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		for _, e := range es {
			if e.left--; e.left == 0 {
				delete(r.cells, e.ci)
			}
		}
		r.mu.Unlock()
	}()
	if len(mine) > 0 {
		// In blobs' order, so neighbours are read at once: a page holds its cells last first.
		slices.SortFunc(mine, func(a, b *entry) int { return cmp.Compare(a.ci, b.ci) })
		var ms []*made
		z, err := r.compressor()
		if err == nil {
			cis := make([]int32, len(mine))
			for i, e := range mine {
				cis[i] = e.ci
			}
			var buf []byte
			ms, err = r.pl.makeEach(z, &buf, cis, r.plain)
			r.idle(z)
		}
		for i, e := range mine {
			if e.err = err; err == nil {
				e.m = ms[i]
			}
			close(e.done)
		}
	}
	for _, e := range es {
		select {
		case <-e.done:
		case <-r.ctx.Done():
			return r.ctx.Err()
		}
		if e.err != nil {
			return e.err
		}
	}
	return r.pl.assemble(p, cuts, kept[:n], out, func(ci int32) *made { return es[ci].m })
}

func (r *random) compressor() (*Compressor, error) {
	select {
	case z := <-r.zs:
		return z, nil
	default:
		return NewCompressor(r.pl.w.Params.Params)
	}
}

func (r *random) idle(z *Compressor) {
	select {
	case r.zs <- z:
	default:
		z.Close()
	}
}

func (r *random) release() error {
	for {
		select {
		case z := <-r.zs:
			z.Close()
		default:
			return nil
		}
	}
}

// planOf is makePlan, kept in cache: it walks the whole skeleton.
func planOf(cache reassemble.Cache, p Params, skel io.ReaderAt, skelSize, size int64) (*plan, error) {
	if cache != nil {
		if v, ok := cache.Get("plan"); ok {
			return v.(*plan), nil
		}
	}
	pl, err := makePlan(p, skel, skelSize, size)
	if err == nil && cache != nil {
		cache.Put("plan", pl, int64(len(pl.pages))*24+int64(len(pl.cells))*48+int64(len(pl.refs))*4)
	}
	return pl, err
}

// BuildRange writes [off, off+n) as ReaderAt reads it, a page at a time: a page needs every
// cell with a cut on it, so a range pays for its edge cells whole. With a Cache, the plan
// is made once.
func (o Op) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	ra, release, err := o.ReaderAt(ctx, env, params, inputs, size)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, io.NewSectionReader(ra, off, n))
	return errors.Join(err, release())
}
