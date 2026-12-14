// Package sqliteblob decomposes a SQLite database whose rows carry zlib streams into the
// streams' plain text and a skeleton of the rest (ops/sqliteblob): a map database rewritten
// for a release changes in every page, while most of its rows' content does not, and only
// the plain text shows that to a delta.
//
// A table's blob column is taken when most of its first rows hold a uint32le plain size
// then a zlib stream, and an md5 column with it when most of those rows' 16-byte blob in it
// is md5 of that value. Cells the settings do not reproduce are kept whole.
package sqliteblob

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
	izlib "github.com/W-Floyd/go-reassemble/internal/zlib"
	sop "github.com/W-Floyd/go-reassemble/ops/sqliteblob"
)

var ID = reassemble.OpID{Name: "sqliteblob", Version: 1}

// Kinds the children are emitted with: path keys of their own, apart from the database's
// at the same path, which pack finds bases by (a Raw object has none, and is never packed).
const (
	Kind         = "sqlite-blobs"
	SkeletonKind = "sqlite-skeleton"
)

const (
	// sample is how many of a table's first rows decide its columns.
	sample = 256
	// maxRaw is the share of cells the zlib settings may miss, past minRaw of them: each is
	// kept whole, and past it the database is another encoder's, better left as it is.
	maxRaw = 0.1
	minRaw = 16
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= 512 && bytes.HasPrefix(head, []byte("SQLite format 3\x00"))
}

type db struct {
	obj   io.ReaderAt
	ps, u int
	pages int64
}

func (d *db) page(p uint32, b []byte) error {
	if p < 1 || int64(p) > d.pages {
		return fmt.Errorf("page %d of %d", p, d.pages)
	}
	_, err := d.obj.ReadAt(b[:d.ps], int64(p-1)*int64(d.ps))
	return err
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	hb := make([]byte, 100)
	if _, err := obj.ReadAt(hb, 0); err != nil {
		return nil, err
	}
	ps := int(binary.BigEndian.Uint16(hb[16:]))
	if ps == 1 {
		ps = 65536
	}
	p := sop.Params{PageSize: ps, Reserved: int(hb[20])}
	if ps < 512 || ps&(ps-1) != 0 || p.Usable() < 480 {
		return nil, fmt.Errorf("page size %d, %d reserved", ps, p.Reserved)
	}
	if size%int64(ps) != 0 {
		return nil, fmt.Errorf("%d bytes is not a whole number of %d-byte pages", size, ps)
	}
	d := &db{obj: obj, ps: ps, u: p.Usable(), pages: size / int64(ps)}
	roots, err := d.tables()
	if err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	var samples [][2][]byte // (stream, plain)
	for _, root := range roots {
		t, s, err := d.columns(root)
		if err != nil {
			return nil, fmt.Errorf("table at page %d: %w", root, err)
		}
		if t != nil {
			p.Tables = append(p.Tables, *t)
			samples = append(samples, s...)
		}
	}
	if len(p.Tables) == 0 {
		return nil, errors.New("no table with zlib blobs")
	}
	if p.Params, err = settings(samples); err != nil {
		return nil, err
	}
	raw, cells, err := d.check(ctx, p)
	if err != nil {
		return nil, err
	}
	if len(raw) > minRaw && float64(len(raw)) > maxRaw*float64(cells) {
		return nil, fmt.Errorf("zlib %+v reproduces only %d of %d cells", p.Params, cells-len(raw), cells)
	}
	p.Raw = raw
	if cells == len(raw) {
		return nil, errors.New("zlib reproduces no cell")
	}

	bpr, bpw := io.Pipe()
	go func() { bpw.CloseWithError(d.blobs(ctx, p, bpw)) }()
	blobs := emit.ChildAsync(bpr, reassemble.Hint{Path: obj.Hint().Path, Kind: Kind})
	spr, spw := io.Pipe()
	go func() { spw.CloseWithError(d.skeleton(p, spw)) }()
	skel, err := emit.Child(spr, reassemble.Hint{Path: obj.Hint().Path, Kind: SkeletonKind})
	spr.CloseWithError(errors.New("sqliteblob: skeleton no longer read"))
	in, berr := blobs()
	bpr.CloseWithError(errors.New("sqliteblob: blobs no longer read"))
	if err != nil {
		return nil, err
	}
	if berr != nil {
		return nil, berr
	}
	return &reassemble.Proposal{Op: sop.ID, Params: p, Inputs: []reassemble.InputSpec{in, skel}}, nil
}

// walk is a walk of the file itself. It holds the leaf being walked and its overflow
// pages, which its cells' values are read from, and gives visit each page with its bytes.
type walk struct {
	*sop.Walker
	d     *db
	last  []byte
	group map[uint32][]byte
	free  [][]byte
}

func (d *db) walker(p sop.Params, visit func(sop.Visit, []byte) error) *walk {
	w := &walk{Walker: &sop.Walker{Params: p, Pages: d.pages, Raw: sop.RawSet(p.Raw)}, d: d, group: map[uint32][]byte{}}
	w.Read = func(pg uint32) ([]byte, error) {
		if n := len(w.free); n > 0 {
			w.last, w.free = w.free[n-1], w.free[:n-1]
		} else {
			w.last = make([]byte, d.ps)
		}
		return w.last, d.page(pg, w.last)
	}
	w.Visit = func(v sop.Visit) error {
		if v.Kind == sop.Leaf {
			for q, b := range w.group {
				w.free = append(w.free, b)
				delete(w.group, q)
			}
		}
		if v.Kind == sop.Leaf || v.Kind == sop.Overflow {
			w.group[v.Page] = w.last
		} else {
			w.free = append(w.free, w.last)
		}
		if visit == nil {
			return nil
		}
		return visit(v, w.last)
	}
	return w
}

// value is payload bytes [a, b) of c, a cell of the leaf being walked.
func (w *walk) value(c *sop.Cell, a, b int) ([]byte, error) {
	u := w.d.u
	out := make([]byte, b-a)
	if a < c.L {
		copy(out, w.group[c.Page][c.Head+a:c.Head+min(b, c.L)])
	}
	for k, q := range c.Overflow {
		s := c.L + k*(u-4)
		e := min(c.P, s+u-4)
		if lo, hi := max(a, s), min(b, e); lo < hi {
			pg := w.group[q]
			if pg == nil {
				return nil, fmt.Errorf("sqliteblob: overflow page %d not held", q)
			}
			copy(out[lo-a:hi-a], pg[4+lo-s:4+hi-s])
		}
	}
	return out, nil
}

// inflater decompresses values, reusing its decoder: a new one's allocations cost more
// than a typical small value's inflating.
type inflater struct {
	br bytes.Reader
	zr io.ReadCloser
}

// inflate decompresses a value, size prefix and stream, which must be one zlib stream,
// all of it, of exactly that many bytes, into buf if it has room.
func (f *inflater) inflate(v, buf []byte) ([]byte, bool) {
	if len(v) < 4 {
		return nil, false
	}
	n := int64(binary.LittleEndian.Uint32(v))
	if n > 1032*int64(len(v)) { // past deflate's greatest ratio
		return nil, false
	}
	f.br.Reset(v[4:])
	var err error
	if f.zr == nil {
		f.zr, err = zlib.NewReader(&f.br)
	} else {
		err = f.zr.(zlib.Resetter).Reset(&f.br, nil)
	}
	if err != nil {
		return nil, false
	}
	plain := slices.Grow(buf[:0], int(n))[:n]
	if _, err := io.ReadFull(f.zr, plain); err != nil {
		return nil, false
	}
	var one [1]byte
	if k, err := f.zr.Read(one[:]); k != 0 || err != io.EOF || f.br.Len() != 0 {
		return nil, false
	}
	return plain, true
}

// check walks the tables and compresses each cell's plain text back on every core,
// returning the cells it does not reproduce, as Params.Raw lists them, and how many cells
// were tried.
func (d *db) check(ctx context.Context, p sop.Params) ([][2]uint32, int, error) {
	w := d.walker(p, nil)
	type item struct {
		c      *sop.Cell
		v, sum []byte // the blob value, and the md5 value if any
	}
	batches := make(chan []item, 64)
	var mu sync.Mutex
	var raw [][2]uint32
	var firstErr error
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			z, zerr := izlib.NewDeflater(p.Params)
			if zerr == nil {
				defer z.Close()
			}
			var plain, out []byte
			var f inflater
			for b := range batches {
				for _, it := range b {
					ok, err := false, zerr
					if err == nil {
						ok, err = reproduces(it.v, it.sum, &f, z, &plain, &out)
					}
					if err != nil || !ok {
						mu.Lock()
						if err != nil {
							firstErr = errors.Join(firstErr, err)
						} else {
							raw = append(raw, [2]uint32{it.c.Page, uint32(it.c.Slot)})
						}
						mu.Unlock()
					}
				}
			}
		})
	}
	var b []item
	n := 0
	w.Cell = func(c *sop.Cell) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		it := item{c: c}
		var err error
		if it.v, err = w.value(c, c.Blob, c.Blob+c.BlobLen); err != nil {
			return err
		}
		if c.MD5 >= 0 {
			if it.sum, err = w.value(c, c.MD5, c.MD5+md5.Size); err != nil {
				return err
			}
		}
		if b, n = append(b, it), n+len(it.v); len(b) == batch || n >= batchBytes {
			n = 0
			batches <- b
			b = nil
		}
		return nil
	}
	err := w.Walk()
	batches <- b
	close(batches)
	wg.Wait()
	if err = errors.Join(err, firstErr); err != nil {
		return nil, 0, err
	}
	slices.SortFunc(raw, func(a, b [2]uint32) int {
		if a[0] != b[0] {
			return int(a[0]) - int(b[0])
		}
		return int(a[1]) - int(b[1])
	})
	return raw, w.Cells(), nil
}

// A batch is the cells that go to a worker at once: one at a time, the handoffs cost more
// than a typical small cell's work. Its bytes are bounded too, for the windows' memory.
const (
	batch      = 256
	batchBytes = 1 << 20
)

// reproduces says whether z compresses a blob value's plain text to its stream, and sum,
// if any, is md5 of the value.
func reproduces(v, sum []byte, f *inflater, z *izlib.Deflater, plain, out *[]byte) (bool, error) {
	var ok bool
	*plain, ok = f.inflate(v, *plain)
	if !ok {
		return false, nil
	}
	var err error
	if *out, err = z.Deflate((*out)[:0], *plain); err != nil {
		return false, err
	}
	if !bytes.Equal(*out, v[4:]) {
		return false, nil
	}
	if sum != nil {
		if m := md5.Sum(v); !bytes.Equal(m[:], sum) {
			return false, nil
		}
	}
	return true, nil
}

// blobs writes the made cells' plain text to w in walk order, inflating on every core a
// window ahead of the writer.
func (d *db) blobs(ctx context.Context, p sop.Params, w io.Writer) error {
	type job struct {
		cells []*sop.Cell
		vs    [][]byte
		plain int64
		out   chan [][]byte
		err   chan error
	}
	workers := runtime.GOMAXPROCS(0)
	window := make(chan *job, 16*workers)
	jobs := make(chan *job, 16*workers)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			var f inflater
			for j := range jobs {
				var err error
				for i, v := range j.vs {
					plain, ok := f.inflate(v, nil)
					if !ok {
						err = fmt.Errorf("sqliteblob: page %d cell %d no longer inflates", j.cells[i].Page, j.cells[i].Slot)
						break
					}
					j.vs[i] = plain
				}
				j.out <- j.vs
				j.err <- err
			}
		})
	}
	walkErr := make(chan error, 1)
	go func() {
		defer close(jobs)
		defer close(window)
		wk := d.walker(p, nil)
		j := &job{}
		send := func() error {
			j.out, j.err = make(chan [][]byte, 1), make(chan error, 1)
			select {
			case window <- j:
			case <-ctx.Done():
				return ctx.Err()
			}
			jobs <- j
			j = &job{}
			return nil
		}
		wk.Cell = func(c *sop.Cell) error {
			v, err := wk.value(c, c.Blob, c.Blob+c.BlobLen)
			if err != nil {
				return err
			}
			j.cells, j.vs = append(j.cells, c), append(j.vs, v)
			j.plain += c.PlainSize()
			if len(j.cells) == batch || j.plain >= batchBytes {
				return send()
			}
			return nil
		}
		err := wk.Walk()
		if err == nil && len(j.cells) > 0 {
			err = send()
		}
		walkErr <- err
	}()
	defer wg.Wait()
	defer cancel()
	for j := range window {
		plains, err := <-j.out, <-j.err
		if err != nil {
			return err
		}
		for _, b := range plains {
			if _, err := w.Write(b); err != nil {
				return err
			}
		}
	}
	return <-walkErr
}

// skeleton writes the skeleton to w: the walked pages less their cuts, then the rest.
func (d *db) skeleton(p sop.Params, w io.Writer) error {
	bw := bufio.NewWriterSize(w, 1<<20)
	wk := d.walker(p, func(v sop.Visit, b []byte) error {
		at := 0
		for _, x := range v.Cuts {
			bw.Write(b[at:x.Off])
			at = x.Off + x.N
		}
		_, err := bw.Write(b[at:])
		return err
	})
	if err := wk.Walk(); err != nil {
		return err
	}
	b := make([]byte, d.ps)
	for pg := int64(1); pg <= d.pages; pg++ {
		if wk.Visited(uint32(pg)) {
			continue
		}
		if err := d.page(uint32(pg), b); err != nil {
			return err
		}
		if _, err := bw.Write(b); err != nil {
			return err
		}
	}
	return bw.Flush()
}
