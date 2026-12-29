// Package zipvfs is the zipvfs op: a SQLite ZIPVFS database (each page compressed into a
// slot of its own, by zlib for @1 and by the codec its params name for @2,
// https://www.sqlite.org/zipvfs/doc/trunk/www/fileformat.wiki) from its pages and
// everything else. inputs: [plain, residue]: plain is the decompressed database, page after
// page; residue is every byte of the file but the page images, in file order, stale bytes in
// padding and free slots included. params: what compresses each page back into its image, for
// @1 zlib's settings (internal/zlib), for @2 a codec's name (codec.go), and the pages that
// does not reproduce, whose images the residue keeps.
//
// Rebuilding walks the residue as the file is laid out: the header and page map, then each
// slot of the data area in file order, whose header names its page; a slot the page map
// points at holds that page's image, any other is free. Images are compressed on every
// core and written in file order. A file past 1 GiB has a gap there that none of this
// counts (lock.go).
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
	"sort"
	"sync"
	"sync/atomic"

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
	FilePage           int // of the file itself, as SQLite's pager writes it; 0 if the header gives none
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
		FilePage: int(be.Uint16(b[16:])),
	}
	if h.FilePage == 1 {
		h.FilePage = 65536
	}
	if h.FilePage < 512 || h.FilePage&(h.FilePage-1) != 0 {
		h.FilePage = 0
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

// Params are @1's: the zlib settings that make each page's image, and the pages they do not,
// ascending.
type Params struct {
	zlib.Params
	Raw  []int64 `json:"raw,omitempty"`
	Lock *Lock   `json:"lock,omitempty"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Compressed databases, their pages compressed again"
}

func (Op) Encodes() {}

func (Op) RangeCost() string {
	return "the page images in it, compressed from just their pages; plan cached"
}

func (Op) Parallel() string {
	return "Build, and a range of over 64 pages, or 256 KiB of them: pages compressed on every core"
}

// Estimate: zlib -6 on every core of a small machine, pages of map data that barely compress.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 300e6} }

func parse(params json.RawMessage) (Params, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, err
	}
	return p, errors.Join(checkRaw(p.Raw), p.Lock.check())
}

func checkRaw(raw []int64) error {
	if !slices.IsSorted(raw) || len(slices.Compact(slices.Clone(raw))) != len(raw) {
		return errors.New("raw pages not ascending")
	}
	return nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	return checkInputs(p.Lock, inputs, size)
}

func checkInputs(lock *Lock, inputs []int64, size int64) error {
	size, err := lock.without(size)
	if err != nil {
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
	return build(ctx, Zlib(p.Params), p.Raw, p.Lock, inputs, size, w)
}

// build writes the file of inputs whose pages c compresses, but for raw.
func build(ctx context.Context, c Codec, raw []int64, lock *Lock, inputs []reassemble.Input, size int64, w io.Writer) error {
	size, err := lock.without(size)
	if err != nil {
		return err
	}
	w = lock.writer(w)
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
	h, ps, err := Plan(raw, res, size)
	if err != nil {
		return err
	}
	if inputs[0].Size() != h.Size {
		return fmt.Errorf("plain database of %d bytes, the header says %d", inputs[0].Size(), h.Size)
	}
	if !inputs[0].Stored() {
		if peak := held(ps); peak <= maxHeld.Load() {
			r, err := inputs[0].Open()
			if err != nil {
				return err
			}
			defer r.Close()
			return stream(ctx, w, ps, res, r, h, c)
		}
	}
	plain, err := inputs[0].ReaderAt()
	if err != nil {
		return err
	}
	return write(ctx, w, ps, res, plain, h.PageSize, c)
}

var errStreamDone = errors.New("zipvfs: written")

// maxHeld bounds the images Build holds to read a plain database being built in order, not
// at random: a file whose slots are in page order holds next to none; one whose slots are
// shuffled, most of itself. Past it the plain database is read at random, which waits on
// its build reaching the pages wanted.
var maxHeld atomic.Int64

func init() { maxHeld.Store(1 << 30) }

// SetMaxHeld sets the images a build may hold to read its plain database in order (1 GiB; 0:
// always read at random), for builds begun after it, and returns what it was.
func SetMaxHeld(n int64) (old int64) { return maxHeld.Swap(n) }

// held is the most image bytes stream holds at once laying out ps: compressed in page
// order, each kept until its slot is written.
func held(ps []Piece) int64 {
	size := map[int64]int64{}
	var pages []int64
	for _, p := range ps {
		if p.Page > 0 {
			size[p.Page] = p.Len
			pages = append(pages, p.Page)
		}
	}
	slices.Sort(pages)
	var made, written, peak int64
	k := 0 // pages[:k] compressed
	for _, p := range ps {
		if p.Page == 0 {
			continue
		}
		for k < len(pages) && pages[k] <= p.Page {
			made += size[pages[k]]
			k++
		}
		peak = max(peak, made-written)
		written += p.Len
	}
	return peak
}

// stream writes ps reading the plain database in order from r: pages are compressed on
// every core as they come, a batch at a time, and each image is held until its slot.
// Reading runs at most a window of pages past the furthest page a slot written so far
// wanted, so what is held stays near held(ps).
func stream(ctx context.Context, w io.Writer, ps []Piece, res []byte, r io.Reader, h Header, c Codec) error {
	workers := runtime.GOMAXPROCS(0)
	batch := batchOf(h.PageSize)
	window := int64(4 * batch * workers)
	isImage := map[int64]bool{}
	for _, p := range ps {
		if p.Page > 0 {
			isImage[p.Page] = true
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	cond := sync.NewCond(&mu)
	images := map[int64][]byte{}
	var want int64 // the furthest page a slot has waited for
	var failed error
	fail := func(err error) {
		mu.Lock()
		if failed == nil {
			failed = err
		}
		cond.Broadcast()
		mu.Unlock()
		cancel()
	}
	type job struct {
		pages []int64
		plain []byte
	}
	jobs := make(chan job, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			z, err := c.NewCompressor()
			if err != nil {
				fail(err)
				for range jobs {
				}
				return
			}
			defer z.Close()
			for j := range jobs {
				ends := make([]int64, len(j.pages))
				for i := range ends {
					ends[i] = int64((i + 1) * h.PageSize)
				}
				img, outs, err := z.CompressEach(nil, j.plain, ends)
				if err != nil {
					fail(err)
					continue
				}
				mu.Lock()
				from := int64(0)
				for i, pg := range j.pages {
					images[pg] = img[from:outs[i]:outs[i]]
					from = outs[i]
				}
				cond.Broadcast()
				mu.Unlock()
			}
		})
	}
	go func() {
		defer close(jobs)
		var j job
		buf := make([]byte, h.PageSize)
		for pg := int64(1); pg <= h.Pages(); pg++ {
			mu.Lock()
			for pg > want+window && failed == nil {
				cond.Wait()
			}
			stop := failed != nil
			mu.Unlock()
			if stop {
				return
			}
			if _, err := io.ReadFull(r, buf); err != nil {
				fail(fmt.Errorf("plain database, page %d: %w", pg, err))
				return
			}
			if !isImage[pg] {
				continue
			}
			j.pages, j.plain = append(j.pages, pg), append(j.plain, buf...)
			if len(j.pages) == batch {
				select {
				case jobs <- j:
				case <-ctx.Done():
					return
				}
				j = job{}
			}
		}
		if len(j.pages) > 0 {
			select {
			case jobs <- j:
			case <-ctx.Done():
			}
		}
	}()
	defer wg.Wait()
	defer fail(errStreamDone) // releases the reader, if waiting on the window
	go func() {
		<-ctx.Done()
		fail(ctx.Err())
	}()
	for _, p := range ps {
		if p.Page == 0 {
			if _, err := w.Write(res[p.From : p.From+p.Len]); err != nil {
				return err
			}
			continue
		}
		mu.Lock()
		if p.Page > want {
			want = p.Page
			cond.Broadcast()
		}
		img, ok := images[p.Page]
		for !ok && failed == nil {
			cond.Wait()
			img, ok = images[p.Page]
		}
		delete(images, p.Page)
		err := failed
		mu.Unlock()
		if !ok {
			return err
		}
		if int64(len(img)) != p.Len {
			return fmt.Errorf("page %d compresses to %d bytes, its image was %d", p.Page, len(img), p.Len)
		}
		if _, err := w.Write(img); err != nil {
			return err
		}
	}
	return nil
}

// Plan lays out a file of size from its residue, res, which keeps raw's images: what Build
// writes, piece by piece.
func Plan(rawPages []int64, res []byte, size int64) (Header, []Piece, error) {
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
	for _, pg := range rawPages {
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

// batchOf is the pages a goroutine compresses at a time: one by one, of 4 KiB each, the
// handoffs between goroutines cost as much CPU as compressing. Larger pages go in fewer, so
// that what the windows of them hold does not grow with the page.
func batchOf(pageSize int) int { return min(64, max(1, 256<<10/pageSize)) }

// write writes ps, compressing images on every core, a window of them ahead of the writer.
func write(ctx context.Context, w io.Writer, ps []Piece, res []byte, plain io.ReaderAt, pageSize int, c Codec) error {
	type job struct {
		pages []int64
		out   chan result
	}
	batch := batchOf(pageSize)
	workers := min(runtime.GOMAXPROCS(0), len(ps)/batch+1)
	window := make(chan *job, 4*workers) // images in order, compressed ahead
	jobs := make(chan *job, 4*workers)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			z, zerr := c.NewCompressor()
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

// result is a batch's images, end to end, and where each ends.
type result struct {
	img  []byte
	ends []int64
	err  error
}

// planned is what Plan made of a residue: the pieces, where each starts in the file, and
// the residue they copy from.
type planned struct {
	h   Header
	ps  []Piece
	at  []int64 // ps[i] starts at at[i]
	res []byte
}

// planOf is the plan for a range read: kept in cache, made from the residue once.
func planOf(cache reassemble.Cache, raw []int64, residue reassemble.Input, size int64) (*planned, error) {
	if cache != nil {
		if v, ok := cache.Get("plan"); ok {
			return v.(*planned), nil
		}
	}
	if residue.Size() > MaxResidue {
		return nil, fmt.Errorf("residue of %d bytes", residue.Size())
	}
	rr, err := residue.Open()
	if err != nil {
		return nil, err
	}
	res, err := io.ReadAll(rr)
	rr.Close()
	if err != nil {
		return nil, err
	}
	h, ps, err := Plan(raw, res, size)
	if err != nil {
		return nil, err
	}
	pl := &planned{h: h, ps: ps, at: make([]int64, len(ps)), res: res}
	var at int64
	for i, pc := range ps {
		pl.at[i] = at
		at += pc.Len
	}
	if at != size {
		return nil, fmt.Errorf("the layout is %d bytes, the file %d", at, size)
	}
	if cache != nil {
		cache.Put("plan", pl, int64(len(res))+int64(len(ps))*32)
	}
	return pl, nil
}

// BuildRange writes the pieces overlapping [off, off+n): residue pieces from the residue,
// page images compressed from just the pages they hold, read from the plain database a run
// of adjacent pages at a time, on every core past a batch. With a Cache, the plan is made once.
func (Op) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	return p.Lock.ranges(size, off, n, w, func(size, off, n int64) error {
		return buildRange(ctx, env, Zlib(p.Params), p.Raw, inputs, size, off, n, w)
	})
}

func buildRange(ctx context.Context, env reassemble.Env, c Codec, raw []int64, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	cache, _ := reassemble.CacheOf(env)
	pl, err := planOf(cache, raw, inputs[1], size)
	if err != nil {
		return err
	}
	if inputs[0].Size() != pl.h.Size {
		return fmt.Errorf("plain database of %d bytes, the header says %d", inputs[0].Size(), pl.h.Size)
	}
	if n == 0 {
		return nil
	}
	first := sort.Search(len(pl.ps), func(i int) bool { return pl.at[i]+pl.ps[i].Len > off })
	last := first
	for last < len(pl.ps) && pl.at[last] < off+n {
		last++
	}
	pieces := pl.ps[first:last]
	// The pages the range needs, read in runs of adjacent ones.
	var want []int64
	for _, pc := range pieces {
		if pc.Page > 0 {
			want = append(want, pc.Page)
		}
	}
	slices.Sort(want)
	want = slices.Compact(want)
	ps := int64(pl.h.PageSize)
	pages := make(map[int64][]byte, len(want))
	for i := 0; i < len(want); {
		j := i + 1
		for j < len(want) && want[j] == want[j-1]+1 {
			j++
		}
		b, err := readRange(inputs[0], (want[i]-1)*ps, int64(j-i)*ps)
		if err != nil {
			return err
		}
		for k := i; k < j; k++ {
			pages[want[k]] = b[int64(k-i)*ps : int64(k-i+1)*ps]
		}
		i = j
	}
	if len(want) > batchOf(pl.h.PageSize) {
		out := &clip{w: w, skip: off - pl.at[first], n: n}
		return write(ctx, out, pieces, pl.res, pageMap{pages, ps}, pl.h.PageSize, c)
	}
	var z Compressor
	if len(want) > 0 {
		if z, err = c.NewCompressor(); err != nil {
			return err
		}
		defer z.Close()
	}
	for i, pc := range pieces {
		if err := ctx.Err(); err != nil {
			return err
		}
		var b []byte
		if pc.Page == 0 {
			b = pl.res[pc.From : pc.From+pc.Len]
		} else if b, err = z.Compress(nil, pages[pc.Page]); err != nil {
			return err
		} else if int64(len(b)) != pc.Len {
			return fmt.Errorf("page %d compresses to %d bytes, its image was %d", pc.Page, len(b), pc.Len)
		}
		start := pl.at[first+i]
		lo, hi := max(off, start)-start, min(off+n, start+pc.Len)-start
		if _, err := w.Write(b[lo:hi]); err != nil {
			return err
		}
	}
	return nil
}

// pageMap reads the pages it holds, one at a time, where they are in the plain database.
type pageMap struct {
	pages map[int64][]byte
	size  int64
}

func (m pageMap) ReadAt(b []byte, off int64) (int, error) {
	n := copy(b, m.pages[off/m.size+1])
	if n < len(b) {
		return n, io.ErrUnexpectedEOF
	}
	return n, nil
}

// clip passes on n bytes of what is written to it after the first skip.
type clip struct {
	w       io.Writer
	skip, n int64
}

func (v *clip) Write(p []byte) (int, error) {
	total := len(p)
	k := min(int64(len(p)), v.skip)
	p, v.skip = p[k:], v.skip-k
	p = p[:min(int64(len(p)), v.n)]
	v.n -= int64(len(p))
	if len(p) > 0 {
		if _, err := v.w.Write(p); err != nil {
			return 0, err
		}
	}
	return total, nil
}

func readRange(in reassemble.Input, off, n int64) ([]byte, error) {
	r, err := in.OpenRange(off, n)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, fmt.Errorf("reading [%d, +%d): %w", off, n, err)
	}
	return b, nil
}
