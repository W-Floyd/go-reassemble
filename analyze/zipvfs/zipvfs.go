// Package zipvfs decomposes a SQLite ZIPVFS database into its decompressed pages, as a
// plain SQLite database, and the rest (ops/zipvfs): the pages of a database that changed
// between releases differ, compressed, in nearly every byte, and a later analyzer can only
// look into the plain one.
package zipvfs

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/ndsc"
	izlib "github.com/W-Floyd/go-reassemble/internal/zlib"
	zop "github.com/W-Floyd/go-reassemble/ops/zipvfs"
)

var (
	ID     = reassemble.OpID{Name: "zipvfs", Version: 1}
	NDSCID = reassemble.OpID{Name: "zipvfs-ndsc", Version: 1}
)

// maxRaw is the share of pages the zlib settings may miss, past minRaw of them: each costs
// its image in the residue as well as its page, and past it the file is another encoder's,
// better left whole than stored twice over.
const (
	maxRaw = 0.1
	minRaw = 16
)

// Analyzer is for files of zlib's pages.
type Analyzer struct {
	// LockOff is where the lock page is, for tests of files that reach it; 0: zop.LockOff.
	LockOff int64
}

// NDSC is for files of ndsc's. It is an analyzer of its own, not a later version of Analyzer,
// so that a rescan of a store tries it on what Analyzer left without redoing what it did.
type NDSC struct {
	LockOff int64 // as Analyzer's
}

func (NDSC) ID() reassemble.OpID { return NDSCID }

func (NDSC) Parallel() string { return Analyzer{}.Parallel() }

func (NDSC) Role() reassemble.Role { return Analyzer{}.Role() }

func (NDSC) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= zop.HeaderSize && bytes.HasPrefix(head, []byte("ZV-ndsc\x00"))
}

// Fingerprint is Analyzer's.
func (NDSC) Fingerprint() string { return Analyzer{}.Fingerprint() }

func (a NDSC) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	return analyze(ctx, obj, emit, "ndsc", a.LockOff, func(io.ReaderAt, zop.Header, []zop.Entry, []int64) (codec, error) {
		return codec{
			Codec:       zop.NDSC{},
			newInflater: func() (inflater, error) { return ndscInflater{}, nil },
			op:          zop.ID2,
			params:      func(raw []int64, lock *zop.Lock) any { return zop.Params2{Codec: "ndsc", Raw: raw, Lock: lock} },
		}, nil
	})
}

// codec is a file's: what decompresses its pages, compresses them again, and says so in a
// recipe.
type codec struct {
	zop.Codec
	newInflater func() (inflater, error)
	op          reassemble.OpID
	params      func(raw []int64, lock *zop.Lock) any
}

// inflater decompresses images as izlib.Inflater does.
type inflater interface {
	InflateEach(dst, src []byte, ends, maxes []int64) ([]byte, []int64)
	Close()
}

type ndscInflater struct{}

func (ndscInflater) Close() {}

func (ndscInflater) InflateEach(dst, src []byte, ends, maxes []int64) ([]byte, []int64) {
	outs, from := make([]int64, len(ends)), int64(0)
	var total int64
	for _, m := range maxes {
		total += m
	}
	dst = slices.Grow(dst, int(total))
	for i, end := range ends {
		page, err := ndsc.Decode(dst, src[from:end], int(maxes[i]))
		if from = end; err != nil {
			outs[i] = -1
			continue
		}
		dst, outs[i] = page, int64(len(page))
	}
	return dst, outs
}

func (Analyzer) ID() reassemble.OpID { return ID }

// Fingerprint: files that reach the lock page, refused before it was known of, are tried
// again, without a new version, which would redo every file decomposed.
func (Analyzer) Fingerprint() string { return "lock" }

// Whole: the header says where the data area ends, and SQLite writes whole pages, the last
// one the end is in: so of 157 databases, 13 of them in parts, all are.
func (a Analyzer) Whole(r io.ReaderAt, size int64) bool { return whole(r, size, a.LockOff) }

func (a NDSC) Whole(r io.ReaderAt, size int64) bool { return whole(r, size, a.LockOff) }

func whole(r io.ReaderAt, size, lockOff int64) bool {
	b := make([]byte, zop.HeaderSize)
	if _, err := r.ReadAt(b, 0); err != nil && err != io.EOF {
		return false
	}
	h, err := zop.ParseHeader(b)
	if err != nil || h.FilePage == 0 || h.DataEnd <= h.DataStart {
		return false
	}
	lock, err := lockOf(h, lockOff)
	if err != nil {
		return false
	}
	end, page := h.DataEnd, int64(h.FilePage)
	if lock != nil {
		end += lock.Len
	}
	return size >= end && size-end < page && size%page == 0
}

// lockOf is the lock page of a file of h, nil if its data area ends before it.
func lockOf(h zop.Header, off int64) (*zop.Lock, error) {
	off = cmp.Or(off, zop.LockOff)
	switch {
	case h.DataEnd <= off:
		return nil, nil
	case h.FilePage == 0:
		return nil, errors.New("no page size, of a file past its lock page")
	}
	return &zop.Lock{Off: off, Len: int64(h.FilePage)}, nil
}

func (Analyzer) Parallel() string { return "pages decompressed on every core" }

// Role: its children are synthetic, a re-encoding of a file already found, for space.
func (Analyzer) Role() reassemble.Role { return reassemble.Compact }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= zop.HeaderSize && bytes.HasPrefix(head, []byte("ZV-zlib\x00"))
}

func (a Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	return analyze(ctx, obj, emit, "zlib", a.LockOff, func(obj io.ReaderAt, h zop.Header, es []zop.Entry, used []int64) (codec, error) {
		zp, err := settings(obj, h, es, used)
		return codec{
			Codec: zop.Zlib(zp),
			newInflater: func() (inflater, error) {
				f, err := izlib.NewInflater()
				if err != nil {
					return nil, err
				}
				return f, nil
			},
			op:     zop.ID,
			params: func(raw []int64, lock *zop.Lock) any { return zop.Params{Params: zp, Raw: raw, Lock: lock} },
		}, err
	})
}

// analyze decomposes file, whose pages are to be algo's, by the codec that codecOf finds from
// its layout: used are the pages with an image, in file order.
func analyze(ctx context.Context, file reassemble.Object, emit reassemble.Emitter, algo string, lockOff int64, codecOf func(obj io.ReaderAt, h zop.Header, es []zop.Entry, used []int64) (codec, error)) (*reassemble.Proposal, error) {
	hb := make([]byte, zop.HeaderSize)
	if _, err := file.ReadAt(hb, 0); err != nil {
		return nil, err
	}
	h, err := zop.ParseHeader(hb)
	if err != nil {
		return nil, err
	}
	if h.Algo != algo {
		return nil, fmt.Errorf("pages compressed by %q", h.Algo)
	}
	lock, err := lockOf(h, lockOff)
	if err != nil {
		return nil, err
	}
	// From here on, the file is what the format's offsets are of: the file without the page.
	obj, size := lock.Reader(file), file.Size()
	if lock != nil {
		page := make([]byte, lock.Len)
		if _, err := file.ReadAt(page, lock.Off); err != nil {
			return nil, err
		}
		if slices.ContainsFunc(page, func(b byte) bool { return b != 0 }) {
			return nil, errors.New("lock page not zeros")
		}
		size -= lock.Len
	}
	if h.DataEnd > size {
		return nil, fmt.Errorf("data area ends at %d, past the file's %d bytes", h.DataEnd, size)
	}
	mb := make([]byte, h.MapEnd()-zop.HeaderSize)
	if _, err := obj.ReadAt(mb, zop.HeaderSize); err != nil {
		return nil, err
	}
	es, err := zop.ParseMap(h, mb)
	if err != nil {
		return nil, err
	}
	// Laid out with every image in place, residue offsets are the file's.
	var used []int64 // pages with an image, in file order
	at := func(off int64, n int) ([]byte, error) {
		b := make([]byte, n)
		_, err := obj.ReadAt(b, off)
		return b, err
	}
	if _, _, err := zop.Walk(h, es, at, func(pg int64) bool { used = append(used, pg); return true }, size); err != nil {
		return nil, err
	}
	if len(used) == 0 {
		return nil, errors.New("no pages")
	}
	if h.Size%int64(h.PageSize) != 0 {
		return nil, fmt.Errorf("database of %d bytes, not whole %d-byte pages", h.Size, h.PageSize)
	}
	c, err := codecOf(obj, h, es, used)
	if err != nil {
		return nil, err
	}
	isUsed := make(map[int64]bool, len(used))
	for _, pg := range used {
		isUsed[pg] = true
	}
	type done struct {
		raw []int64
		err error
	}
	dc := make(chan done, 1)
	pr, pw := io.Pipe()
	go func() {
		raw, err := pages(ctx, obj, h, es, isUsed, c, pw)
		pw.CloseWithError(err)
		dc <- done{raw, err}
	}()
	plain := emit.ChildAsync(pr, reassemble.Hint{Path: file.Hint().Path, Synthetic: true})
	in, err := plain()
	pr.CloseWithError(errors.New("zipvfs: plain database no longer read"))
	d := <-dc
	if err != nil {
		return nil, err
	}
	if d.err != nil {
		return nil, d.err
	}
	raw := d.raw
	if len(raw) > minRaw && float64(len(raw)) > maxRaw*float64(len(used)) {
		return nil, fmt.Errorf("%s %+v reproduces only %d of %d pages", algo, c.Codec, len(used)-len(raw), len(used))
	}
	isRaw := map[int64]bool{}
	for _, pg := range raw {
		isRaw[pg] = true
	}
	residue, err := residueOf(obj, es, used, isRaw, size)
	if err != nil {
		return nil, err
	}
	if err := proveLayout(ctx, obj, size, es, raw, residue); err != nil {
		return nil, err
	}
	res, err := emit.Raw(bytes.NewReader(residue))
	if err != nil {
		return nil, err
	}
	// Verified: pages compared every used page's image with zop's compression of the very
	// page it wrote to the plain database, and proveLayout every other byte with zop's layout.
	return &reassemble.Proposal{Op: c.op, Params: c.params(raw, lock), Inputs: []reassemble.InputSpec{in, res}, Verified: true}, nil
}

// image reads page pg's image.
func image(obj io.ReaderAt, es []zop.Entry, pg int64) ([]byte, error) {
	e := es[pg-1]
	b := make([]byte, e.Size)
	_, err := obj.ReadAt(b, e.Off+6)
	return b, err
}

// inflate decompresses an image, which must be one zlib stream, all of it, of one page.
func inflate(f *izlib.Inflater, img []byte, pageSize int, page []byte) ([]byte, error) {
	page, ok := f.Inflate(page[:0], img, pageSize)
	if !ok || len(page) != pageSize {
		return page, errors.New("not one zlib stream of a page")
	}
	return page, nil
}

// settings finds the zlib settings that reproduce the first pages, trying zlib's level 6,
// then the others, at the window the stream's header names.
func settings(obj io.ReaderAt, h zop.Header, es []zop.Entry, used []int64) (izlib.Params, error) {
	sample := used[:min(len(used), 16)]
	type pair struct{ plain, img []byte }
	var ps []pair
	f, err := izlib.NewInflater()
	if err != nil {
		return izlib.Params{}, err
	}
	defer f.Close()
	for _, pg := range sample {
		img, err := image(obj, es, pg)
		if err != nil {
			return izlib.Params{}, err
		}
		page, err := inflate(f, img, h.PageSize, nil)
		if err != nil {
			return izlib.Params{}, fmt.Errorf("page %d: %w", pg, err)
		}
		ps = append(ps, pair{page, img})
	}
	window := 15
	if len(ps[0].img) > 0 {
		window = int(ps[0].img[0]>>4) + 8
	}
	var out []byte
	for _, level := range []int{6, 9, 1, 2, 3, 4, 5, 7, 8} {
		for _, mem := range []int{8, 9} {
			zp := izlib.Params{Level: level, WindowBits: window, MemLevel: mem}
			n := 0
			for _, p := range ps {
				out, _ = izlib.Deflate(out[:0], p.plain, zp)
				if bytes.Equal(out, p.img) {
					n++
				}
			}
			if 2*n > len(ps) {
				return zp, nil
			}
		}
	}
	return izlib.Params{}, errors.New("no zlib settings reproduce its pages")
}

// residueOf is the file without the images of used pages not in raw: what Walk, told which
// images the residue keeps, lays out again.
func residueOf(obj io.ReaderAt, es []zop.Entry, used []int64, raw map[int64]bool, size int64) ([]byte, error) {
	type cut struct{ off, n int64 }
	var cuts []cut
	for _, pg := range used {
		if !raw[pg] && es[pg-1].Size > 0 {
			cuts = append(cuts, cut{es[pg-1].Off + 6, int64(es[pg-1].Size)})
		}
	}
	slices.SortFunc(cuts, func(a, b cut) int { return int(a.off - b.off) })
	var res bytes.Buffer
	var pos int64
	for _, c := range cuts {
		if err := copyRange(&res, obj, pos, c.off-pos); err != nil {
			return nil, err
		}
		pos = c.off + c.n
	}
	if err := copyRange(&res, obj, pos, size-pos); err != nil {
		return nil, err
	}
	return res.Bytes(), nil
}

func copyRange(w io.Writer, r io.ReaderAt, off, n int64) error {
	if n < 0 {
		return fmt.Errorf("zipvfs: images overlap at %d", off)
	}
	_, err := io.Copy(w, io.NewSectionReader(r, off, n))
	return err
}

// Reads of images take runs of pages whose slots lie close together, up to runBytes: one
// read a page cost a quarter of ingest's CPU in system calls.
const (
	runBytes = 1 << 20
	runGap   = 4 << 10
)

// pages writes the plain database to w, page after page, a page with no image as zeros,
// inflating on every core a window ahead of the writer. Each used page is compressed with
// c as zop compresses it, and compared with its image: it returns the pages that differ,
// ascending.
func pages(ctx context.Context, obj io.ReaderAt, h zop.Header, es []zop.Entry, used map[int64]bool, c codec, w io.Writer) ([]int64, error) {
	type job struct {
		first, n int64 // pages first..first+n-1; n 0: one page of zeros
		out      chan [][]byte
		raw      chan []int64
		err      chan error
	}
	workers := runtime.GOMAXPROCS(0)
	window := make(chan *job, 8*workers)
	jobs := make(chan *job, 8*workers)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			f, ferr := c.newInflater()
			if ferr == nil {
				defer f.Close()
			}
			z, zerr := c.NewCompressor()
			if zerr == nil {
				defer z.Close()
			}
			var buf, imgs, plains, check []byte
			for j := range jobs {
				var out [][]byte
				var raw []int64
				err := errors.Join(ferr, zerr)
				lo := es[j.first-1].Off + 6
				last := es[j.first+j.n-2]
				if err == nil {
					buf = slices.Grow(buf[:0], int(last.Off+6+int64(last.Size)-lo))[:last.Off+6+int64(last.Size)-lo]
					_, err = obj.ReadAt(buf, lo)
				}
				// The run's images end to end, inflated and the used pages compressed back
				// in one call each: one per page cost the scheduler more than the work.
				imgs, plains = imgs[:0], plains[:0]
				var ends, maxes, usedEnds []int64
				var usedPages []int64
				if err == nil {
					for pg := j.first; pg < j.first+j.n; pg++ {
						e := es[pg-1]
						imgs = append(imgs, buf[e.Off+6-lo:e.Off+6-lo+int64(e.Size)]...)
						ends = append(ends, int64(len(imgs)))
						maxes = append(maxes, int64(h.PageSize))
					}
					var outs []int64
					plains, outs = f.InflateEach(plains, imgs, ends, maxes)
					for i, o := range outs {
						if o != int64((i+1)*h.PageSize) {
							err = fmt.Errorf("page %d: not one compressed page", j.first+int64(i))
							break
						}
					}
				}
				check = check[:0]
				for i := 0; err == nil && i < int(j.n); i++ {
					page := plains[i*h.PageSize : (i+1)*h.PageSize : (i+1)*h.PageSize]
					out = append(out, page)
					if pg := j.first + int64(i); used[pg] {
						check = append(check, page...)
						usedEnds = append(usedEnds, int64(len(check)))
						usedPages = append(usedPages, pg)
					}
				}
				if err == nil && len(usedPages) > 0 {
					var made []byte
					var outs []int64
					if made, outs, err = z.CompressEach(nil, check, usedEnds); err == nil {
						from := int64(0)
						for k, pg := range usedPages {
							i := pg - j.first
							img := imgs[ends[i]-int64(es[pg-1].Size) : ends[i]]
							if !bytes.Equal(made[from:outs[k]], img) {
								raw = append(raw, pg)
							}
							from = outs[k]
						}
					}
				}
				plains = nil // handed to the writer with out
				j.out <- out
				j.raw <- raw
				j.err <- err
			}
		})
	}
	go func() {
		defer close(jobs)
		defer close(window)
		for pg := int64(1); pg <= h.Pages(); {
			j := &job{first: pg, out: make(chan [][]byte, 1), raw: make(chan []int64, 1), err: make(chan error, 1)}
			if es[pg-1].Off != 0 {
				lo := es[pg-1].Off
				hi := lo + 6 + int64(es[pg-1].Size)
				j.n = 1
				for q := pg + 1; q <= h.Pages(); q++ {
					e := es[q-1]
					if e.Off == 0 || e.Off < hi || e.Off-hi > runGap || e.Off+6+int64(e.Size)-lo > runBytes {
						break
					}
					hi = e.Off + 6 + int64(e.Size)
					j.n++
				}
			}
			select {
			case window <- j:
			case <-ctx.Done():
				return
			}
			if j.n == 0 {
				pg++
				continue
			}
			pg += j.n
			jobs <- j
		}
	}()
	defer wg.Wait()
	defer cancel()
	zeros := make([]byte, h.PageSize)
	var raw []int64
	var written int64 // of the plain database, for the task's progress
	for j := range window {
		if j.n == 0 {
			if _, err := w.Write(zeros); err != nil {
				return nil, err
			}
			written += int64(h.PageSize)
			continue
		}
		out, r, err := <-j.out, <-j.raw, <-j.err
		if err != nil {
			return nil, err
		}
		raw = append(raw, r...)
		for _, page := range out {
			if _, err := w.Write(page); err != nil {
				return nil, err
			}
		}
		written += int64(len(out) * h.PageSize)
		reassemble.Report(ctx, written, h.Size)
	}
	return raw, ctx.Err()
}

// proveLayout checks that zop lays out obj from residue, which keeps raw's images, the other
// pages' images standing in for compressing them: residue pieces match obj's bytes where
// they fall, and each image piece falls where its page's image is.
func proveLayout(ctx context.Context, obj io.ReaderAt, size int64, es []zop.Entry, raw []int64, residue []byte) error {
	_, ps, err := zop.Plan(raw, residue, size)
	if err != nil {
		return err
	}
	br := bufio.NewReaderSize(io.NewSectionReader(obj, 0, size), 1<<20)
	var x int64
	cmp := make([]byte, 64<<10)
	for _, p := range ps {
		if err := ctx.Err(); err != nil {
			return err
		}
		if p.Page > 0 {
			if e := es[p.Page-1]; e.Off+6 != x || int64(e.Size) != p.Len {
				return fmt.Errorf("page %d's image laid out at %d, not %d", p.Page, x, e.Off+6)
			}
			if _, err := br.Discard(int(p.Len)); err != nil {
				return err
			}
			x += p.Len
			continue
		}
		for done := int64(0); done < p.Len; {
			n := min(int64(len(cmp)), p.Len-done)
			if _, err := io.ReadFull(br, cmp[:n]); err != nil {
				return err
			}
			if !bytes.Equal(cmp[:n], residue[p.From+done:p.From+done+n]) {
				return fmt.Errorf("laid out otherwise near %d", x+done)
			}
			done += n
		}
		x += p.Len
	}
	if x != size {
		return fmt.Errorf("laid out %d bytes of %d", x, size)
	}
	return nil
}
