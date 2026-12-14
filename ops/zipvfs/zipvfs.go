// Package zipvfs is the zipvfs@1 op: a SQLite ZIPVFS database (each page compressed into a
// slot of its own, https://www.sqlite.org/zipvfs/doc/trunk/www/fileformat.wiki) from its
// pages and everything else. inputs: [plain, residue]: plain is the decompressed database,
// page after page; residue is every byte of the file but the page images, in file order,
// stale bytes in padding and free slots included. params: the zlib settings that compress
// each page back into its image (internal/zlib), and the pages they do not reproduce, whose
// images the residue keeps.
//
// Rebuilding walks the residue as the file is laid out: the header and page map, then each
// slot of the data area in file order, whose header names its page; a slot the page map
// points at holds that page's image, any other is free. Images are compressed on every
// core and written in file order.
package zipvfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/zlib"
)

var ID = reassemble.OpID{Name: "zipvfs", Version: 1}

const (
	HeaderSize = 200
	slotHdr    = 6 // page number (31 bits), payload size (17 bits)
	mapEntry   = 8
)

// Header is the file's first HeaderSize bytes: the plain database's header with "ZV-" and
// the algorithm in place of its magic, then ZIPVFS's own, big-endian.
type Header struct {
	Algo               string
	DataStart, DataEnd int64
	GapStart, GapEnd   int64
	Size               int64 // of the decompressed database
	PageSize           int
}

func (h Header) Pages() int64 { return h.Size / int64(h.PageSize) }

// MapEnd is where the page map ends.
func (h Header) MapEnd() int64 { return HeaderSize + h.Pages()*mapEntry }

func ParseHeader(b []byte) (Header, error) {
	if len(b) < HeaderSize || !bytes.HasPrefix(b, []byte("ZV-")) {
		return Header{}, errors.New("zipvfs: not a ZIPVFS file")
	}
	be := binary.BigEndian
	i64 := func(o int) int64 { return int64(be.Uint64(b[o:])) }
	h := Header{
		Algo:      string(bytes.TrimRight(b[3:16], "\x00")),
		DataStart: i64(108), DataEnd: i64(116),
		GapStart: i64(124), GapEnd: i64(132),
		Size:     i64(140),
		PageSize: int(be.Uint32(b[172:])),
	}
	switch {
	case h.PageSize < 512 || h.PageSize > 65536 || h.PageSize&(h.PageSize-1) != 0:
		return h, fmt.Errorf("zipvfs: page size %d", h.PageSize)
	case h.Size < 0 || h.Size%int64(h.PageSize) != 0:
		return h, fmt.Errorf("zipvfs: database size %d", h.Size)
	case h.MapEnd() > h.DataStart || h.DataStart > h.DataEnd:
		return h, fmt.Errorf("zipvfs: data area [%d,%d) after a page map ending at %d", h.DataStart, h.DataEnd, h.MapEnd())
	case h.GapEnd < h.GapStart || h.GapEnd > h.GapStart && (h.GapStart < h.DataStart || h.GapEnd > h.DataEnd):
		return h, fmt.Errorf("zipvfs: gap [%d,%d)", h.GapStart, h.GapEnd)
	}
	return h, nil
}

// Entry is a page's page-map entry: Off is its slot's (the slot header, not the image), 0
// for a page with none; Size is its image's.
type Entry struct {
	Off  int64
	Size int
}

// ParseMap reads the page map, b, of h's pages.
func ParseMap(h Header, b []byte) ([]Entry, error) {
	if int64(len(b)) != h.Pages()*mapEntry {
		return nil, fmt.Errorf("zipvfs: page map of %d bytes for %d pages", len(b), h.Pages())
	}
	es := make([]Entry, h.Pages())
	for p := range es {
		v := binary.BigEndian.Uint64(b[p*mapEntry:])
		es[p] = Entry{Off: int64(v >> 24), Size: int(v >> 7 & 0x1ffff)}
	}
	return es, nil
}

// Slot is a slot header: the page it says it holds and the bytes after it.
func Slot(b []byte) (page int64, payload int) {
	v := uint64(binary.BigEndian.Uint16(b))<<32 | uint64(binary.BigEndian.Uint32(b[2:]))
	return int64(v >> 17), int(v & 0x1ffff)
}

// Piece is a run of the file: Len bytes copied from the residue at From, or (Page > 0)
// page Page's image of Len bytes.
type Piece struct {
	From int64
	Page int64
	Len  int64
}

// Walk lays out a file of h and es: its pieces in file order, reading slot headers through
// at, which reads the residue (image says whether a page's image is in it). It fails if the
// file is not laid out as the format says, so a residue made by Walk's own rules is the only
// kind it accepts.
func Walk(h Header, es []Entry, at func(off int64, n int) ([]byte, error), image func(page int64) bool, size int64) ([]Piece, int64, error) {
	var ps []Piece
	var r int64 // residue offset
	copyRun := func(n int64) {
		if n <= 0 {
			return
		}
		if k := len(ps) - 1; k >= 0 && ps[k].Page == 0 && ps[k].From+ps[k].Len == r {
			ps[k].Len += n
		} else {
			ps = append(ps, Piece{From: r, Len: n})
		}
		r += n
	}
	copyRun(h.DataStart)
	for pos := h.DataStart; pos < h.DataEnd; {
		if h.GapEnd > h.GapStart && pos == h.GapStart {
			copyRun(h.GapEnd - h.GapStart)
			pos = h.GapEnd
			continue
		}
		if pos+slotHdr > h.DataEnd {
			return nil, 0, fmt.Errorf("zipvfs: slot header at %d past the data area's end, %d", pos, h.DataEnd)
		}
		b, err := at(r, slotHdr)
		if err != nil {
			return nil, 0, err
		}
		page, payload := Slot(b)
		copyRun(slotHdr)
		if page >= 1 && page <= int64(len(es)) && es[page-1].Off == pos {
			e := es[page-1]
			if e.Size > payload {
				return nil, 0, fmt.Errorf("zipvfs: page %d's image of %d bytes in a %d-byte slot", page, e.Size, payload)
			}
			if image(page) {
				copyRun(int64(e.Size))
			} else if e.Size > 0 {
				ps = append(ps, Piece{Page: page, Len: int64(e.Size)})
			}
			copyRun(int64(payload - e.Size))
		} else {
			copyRun(int64(payload))
		}
		pos += slotHdr + int64(payload)
	}
	var out int64
	for _, p := range ps {
		out += p.Len
	}
	if out > size {
		return nil, 0, fmt.Errorf("zipvfs: data area ends at %d, past the file's %d bytes", out, size)
	}
	copyRun(size - out) // the trailer
	return ps, r, nil
}

// Params are the zlib settings that make each page's image, and the pages they do not,
// ascending.
type Params struct {
	zlib.Params
	Raw []int64 `json:"raw,omitempty"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Estimate: zlib -6 on every core of a small machine, pages of map data that barely compress.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 300e6} }

func parse(params json.RawMessage) (Params, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, err
	}
	if !slices.IsSorted(p.Raw) || len(slices.Compact(slices.Clone(p.Raw))) != len(p.Raw) {
		return p, errors.New("raw pages not ascending")
	}
	return p, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, err := parse(params); err != nil {
		return err
	}
	if len(inputs) != 2 {
		return fmt.Errorf("want inputs [plain, residue], got %d", len(inputs))
	}
	if inputs[1] < HeaderSize || inputs[1] > size {
		return fmt.Errorf("residue of %d bytes for a %d-byte file", inputs[1], size)
	}
	return nil
}

// MaxResidue bounds the residue Build holds in memory: a 600 MB database's is 2.5 MB, more
// with pages zlib does not reproduce.
const MaxResidue = 1 << 30

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	if inputs[1].Size() > MaxResidue {
		return fmt.Errorf("residue of %d bytes", inputs[1].Size())
	}
	rr, err := inputs[1].Open()
	if err != nil {
		return err
	}
	res, err := io.ReadAll(rr)
	rr.Close()
	if err != nil {
		return err
	}
	h, ps, err := Plan(p, res, size)
	if err != nil {
		return err
	}
	plain, err := inputs[0].ReaderAt()
	if err != nil {
		return err
	}
	if inputs[0].Size() != h.Size {
		return fmt.Errorf("plain database of %d bytes, the header says %d", inputs[0].Size(), h.Size)
	}
	return write(ctx, w, ps, res, plain, h.PageSize, p.Params)
}

// Plan lays out a file of size from p and its residue, res: what Build writes, piece by
// piece.
func Plan(p Params, res []byte, size int64) (Header, []Piece, error) {
	h, err := ParseHeader(res)
	if err != nil {
		return h, nil, err
	}
	if int64(len(res)) < h.MapEnd() {
		return h, nil, fmt.Errorf("residue of %d bytes ends inside the page map", len(res))
	}
	es, err := ParseMap(h, res[HeaderSize:h.MapEnd()])
	if err != nil {
		return h, nil, err
	}
	raw := map[int64]bool{}
	for _, pg := range p.Raw {
		raw[pg] = true
	}
	at := func(off int64, n int) ([]byte, error) {
		if off+int64(n) > int64(len(res)) {
			return nil, fmt.Errorf("residue ends at %d, inside a slot header", len(res))
		}
		return res[off : off+int64(n)], nil
	}
	ps, used, err := Walk(h, es, at, func(pg int64) bool { return raw[pg] }, size)
	if err != nil {
		return h, nil, err
	}
	if used != int64(len(res)) {
		return h, nil, fmt.Errorf("the layout uses %d of the residue's %d bytes", used, len(res))
	}
	return h, ps, nil
}

// write writes ps, compressing images on every core, a window of them ahead of the writer,
// in batches: a 4 KiB page each, the handoffs between goroutines cost as much CPU as
// compressing.
func write(ctx context.Context, w io.Writer, ps []Piece, res []byte, plain io.ReaderAt, pageSize int, zp zlib.Params) error {
	const batch = 64
	type job struct {
		pages []int64
		out   chan result
	}
	workers := runtime.GOMAXPROCS(0)
	window := make(chan *job, 4*workers) // images in order, compressed ahead
	jobs := make(chan *job, 4*workers)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			z, zerr := NewCompressor(zp)
			if zerr == nil {
				defer z.Close()
			}
			var pages []byte
			for j := range jobs {
				r := result{err: zerr}
				pages = slices.Grow(pages[:0], len(j.pages)*pageSize)[:len(j.pages)*pageSize]
				ends := make([]int64, len(j.pages))
				for i, pg := range j.pages {
					if r.err != nil {
						break
					}
					if _, r.err = plain.ReadAt(pages[i*pageSize:(i+1)*pageSize], (pg-1)*int64(pageSize)); r.err != nil {
						r.err = fmt.Errorf("page %d: %w", pg, r.err)
					}
					ends[i] = int64((i + 1) * pageSize)
				}
				if r.err == nil {
					r.img, r.ends, r.err = z.CompressEach(nil, pages, ends)
				}
				j.out <- r
			}
		})
	}
	go func() {
		defer close(jobs)
		defer close(window)
		j := &job{}
		send := func() bool {
			j.out = make(chan result, 1)
			select {
			case window <- j:
			case <-ctx.Done():
				return false
			}
			jobs <- j
			j = &job{}
			return true
		}
		for _, p := range ps {
			if p.Page == 0 {
				continue
			}
			if j.pages = append(j.pages, p.Page); len(j.pages) == batch && !send() {
				return
			}
		}
		if len(j.pages) > 0 {
			send()
		}
	}()
	defer wg.Wait()
	defer cancel()
	var cur result
	var k, from int // cur's next image, and where it starts
	var curPages []int64
	for _, p := range ps {
		if p.Page == 0 {
			if _, err := w.Write(res[p.From : p.From+p.Len]); err != nil {
				return err
			}
			continue
		}
		if k == len(curPages) {
			j, ok := <-window
			if !ok {
				return ctx.Err()
			}
			cur, curPages, k, from = <-j.out, j.pages, 0, 0
			if cur.err != nil {
				return cur.err
			}
		}
		img := cur.img[from:int(cur.ends[k])]
		if int64(len(img)) != p.Len {
			return fmt.Errorf("page %d compresses to %d bytes, its image was %d", curPages[k], len(img), p.Len)
		}
		if _, err := w.Write(img); err != nil {
			return err
		}
		from = int(cur.ends[k])
		k++
	}
	return nil
}

// Compressor makes pages' images as Build does: an analyzer that compares its output with
// the images has proved Build's.
type Compressor struct{ d *zlib.Deflater }

func NewCompressor(zp zlib.Params) (*Compressor, error) {
	d, err := zlib.NewDeflater(zp)
	return &Compressor{d}, err
}

// Compress appends page's image to dst.
func (c *Compressor) Compress(dst, page []byte) ([]byte, error) { return c.d.Deflate(dst, page) }

// CompressEach appends the streams of pages lying end to end in src, the ith ending at
// ends[i], to dst end to end, returning where each ends: as Compress does each, in one call.
func (c *Compressor) CompressEach(dst, src []byte, ends []int64) ([]byte, []int64, error) {
	return c.d.DeflateEach(dst, src, ends)
}

func (c *Compressor) Close() { c.d.Close() }

// result is a batch's images, end to end, and where each ends.
type result struct {
	img  []byte
	ends []int64
	err  error
}
