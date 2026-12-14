// Package zipvfs decomposes a SQLite ZIPVFS database into its decompressed pages, as a
// plain SQLite database, and the rest (ops/zipvfs): the pages of a database that changed
// between releases differ, compressed, in nearly every byte, and a later analyzer can only
// look into the plain one.
package zipvfs

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
	izlib "github.com/W-Floyd/go-reassemble/internal/zlib"
	zop "github.com/W-Floyd/go-reassemble/ops/zipvfs"
)

var ID = reassemble.OpID{Name: "zipvfs", Version: 1}

// maxRaw is the share of pages the zlib settings may miss, past minRaw of them: each costs
// its image in the residue as well as its page, and past it the file is another encoder's,
// better left whole than stored twice over.
const (
	maxRaw = 0.1
	minRaw = 16
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= zop.HeaderSize && bytes.HasPrefix(head, []byte("ZV-zlib\x00"))
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	hb := make([]byte, zop.HeaderSize)
	if _, err := obj.ReadAt(hb, 0); err != nil {
		return nil, err
	}
	h, err := zop.ParseHeader(hb)
	if err != nil {
		return nil, err
	}
	if h.Algo != "zlib" {
		return nil, fmt.Errorf("pages compressed by %q", h.Algo)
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
	zp, err := settings(obj, h, es, used)
	if err != nil {
		return nil, err
	}
	raw, err := missed(ctx, obj, h, es, used, zp)
	if err != nil {
		return nil, err
	}
	if len(raw) > minRaw && float64(len(raw)) > maxRaw*float64(len(used)) {
		return nil, fmt.Errorf("zlib %+v reproduces only %d of %d pages", zp, len(used)-len(raw), len(used))
	}
	isRaw := map[int64]bool{}
	for _, pg := range raw {
		isRaw[pg] = true
	}
	residue, err := residueOf(obj, es, used, isRaw, size)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(pages(ctx, obj, h, es, pw)) }()
	plain := emit.ChildAsync(pr, reassemble.Hint{Path: obj.Hint().Path})
	res, err := emit.Raw(bytes.NewReader(residue))
	in, perr := plain()
	pr.CloseWithError(errors.New("zipvfs: plain database no longer read"))
	if err != nil {
		return nil, err
	}
	if perr != nil {
		return nil, perr
	}
	return &reassemble.Proposal{Op: zop.ID, Params: zop.Params{Params: zp, Raw: raw}, Inputs: []reassemble.InputSpec{in, res}}, nil
}

// image reads page pg's image.
func image(obj io.ReaderAt, es []zop.Entry, pg int64) ([]byte, error) {
	e := es[pg-1]
	b := make([]byte, e.Size)
	_, err := obj.ReadAt(b, e.Off+6)
	return b, err
}

// inflate decompresses an image, which must be one zlib stream, all of it, of one page.
func inflate(img []byte, pageSize int, page []byte) error {
	br := bytes.NewReader(img)
	zr, err := zlib.NewReader(br)
	if err != nil {
		return err
	}
	if _, err := io.ReadFull(zr, page[:pageSize]); err != nil {
		return fmt.Errorf("inflates short of a page: %w", err)
	}
	if n, _ := zr.Read(make([]byte, 1)); n != 0 {
		return errors.New("inflates past a page")
	}
	if err := zr.Close(); err != nil {
		return err
	}
	if br.Len() != 0 {
		return fmt.Errorf("%d bytes after the zlib stream", br.Len())
	}
	return nil
}

// settings finds the zlib settings that reproduce the first pages, trying zlib's level 6,
// then the others, at the window the stream's header names.
func settings(obj io.ReaderAt, h zop.Header, es []zop.Entry, used []int64) (izlib.Params, error) {
	sample := used[:min(len(used), 16)]
	type pair struct{ plain, img []byte }
	var ps []pair
	for _, pg := range sample {
		img, err := image(obj, es, pg)
		if err != nil {
			return izlib.Params{}, err
		}
		page := make([]byte, h.PageSize)
		if err := inflate(img, h.PageSize, page); err != nil {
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

// missed returns the used pages zp does not reproduce, ascending, checking on every core.
func missed(ctx context.Context, obj io.ReaderAt, h zop.Header, es []zop.Entry, used []int64, zp izlib.Params) ([]int64, error) {
	var mu sync.Mutex
	var raw []int64
	var firstErr error
	next := make(chan int64)
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			page := make([]byte, h.PageSize)
			var out []byte
			for pg := range next {
				img, err := image(obj, es, pg)
				if err == nil {
					err = inflate(img, h.PageSize, page)
				}
				if err != nil {
					mu.Lock()
					firstErr = errors.Join(firstErr, fmt.Errorf("page %d: %w", pg, err))
					mu.Unlock()
					continue
				}
				out, _ = izlib.Deflate(out[:0], page, zp)
				if !bytes.Equal(out, img) {
					mu.Lock()
					raw = append(raw, pg)
					mu.Unlock()
				}
			}
		})
	}
	for _, pg := range used {
		if ctx.Err() != nil {
			break
		}
		next <- pg
	}
	close(next)
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	slices.Sort(raw)
	return raw, nil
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

// pages writes the plain database to w, page after page, a page with no image as zeros,
// inflating on every core a window ahead of the writer.
func pages(ctx context.Context, obj io.ReaderAt, h zop.Header, es []zop.Entry, w io.Writer) error {
	type job struct {
		pg  int64
		out chan []byte
		err chan error
	}
	workers := runtime.GOMAXPROCS(0)
	window := make(chan *job, 64*workers)
	jobs := make(chan *job, 64*workers)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for j := range jobs {
				page := make([]byte, h.PageSize)
				img, err := image(obj, es, j.pg)
				if err == nil {
					err = inflate(img, h.PageSize, page)
				}
				j.out <- page
				j.err <- err
			}
		})
	}
	go func() {
		defer close(jobs)
		defer close(window)
		for pg := int64(1); pg <= h.Pages(); pg++ {
			j := &job{pg: pg, out: make(chan []byte, 1), err: make(chan error, 1)}
			select {
			case window <- j:
			case <-ctx.Done():
				return
			}
			if es[pg-1].Off == 0 {
				j.out <- make([]byte, h.PageSize)
				j.err <- nil
				continue
			}
			jobs <- j
		}
	}()
	defer wg.Wait()
	defer cancel()
	for j := range window {
		page, err := <-j.out, <-j.err
		if err != nil {
			return fmt.Errorf("page %d: %w", j.pg, err)
		}
		if _, err := w.Write(page); err != nil {
			return err
		}
	}
	return ctx.Err()
}
