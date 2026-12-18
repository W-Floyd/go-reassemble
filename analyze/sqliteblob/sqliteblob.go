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
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/zeebo/blake3"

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

func (Analyzer) Parallel() string { return "blobs on every core" }

// Role: its children are synthetic, a re-encoding of a file already found, for space.
func (Analyzer) Role() reassemble.Role { return reassemble.Compact }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= 512 && bytes.HasPrefix(head, []byte("SQLite format 3\x00"))
}

type db struct {
	obj   io.ReaderAt
	ps, u int
	pages int64
	read  atomic.Int64 // bytes of pages read, for the task's progress
}

func (d *db) page(p uint32, b []byte) error {
	if p < 1 || int64(p) > d.pages {
		return fmt.Errorf("page %d of %d", p, d.pages)
	}
	_, err := d.obj.ReadAt(b[:d.ps], int64(p-1)*int64(d.ps))
	d.read.Add(int64(d.ps))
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
	type done struct {
		res pass
		err error
	}
	dc := make(chan done, 1)
	bpr, bpw := io.Pipe()
	go func() {
		res, err := d.blobs(ctx, p, bpw)
		bpw.CloseWithError(err)
		dc <- done{res, err}
	}()
	in, err := emit.ChildAsync(bpr, reassemble.Hint{Path: obj.Hint().Path, Kind: Kind, Synthetic: true, Data: true})()
	bpr.CloseWithError(errors.New("sqliteblob: blobs no longer read"))
	r := <-dc
	if err != nil {
		return nil, err
	}
	if r.err != nil {
		return nil, r.err
	}
	if len(r.res.raw) > minRaw && float64(len(r.res.raw)) > maxRaw*float64(r.res.cells) {
		return nil, fmt.Errorf("zlib %+v reproduces only %d of %d cells", p.Params, r.res.cells-len(r.res.raw), r.res.cells)
	}
	if r.res.cells == len(r.res.raw) {
		return nil, errors.New("zlib reproduces no cell")
	}
	p.Raw = r.res.raw
	var skel bytes.Buffer
	if err := d.skeleton(p, &skel); err != nil {
		return nil, err
	}
	proved := make(chan error, 1)
	go func() {
		proved <- sop.Prove(ctx, p, bytes.NewReader(skel.Bytes()), int64(skel.Len()), r.res.plain, obj, size, r.res.proofs)
	}()
	sk, err := emit.Child(bytes.NewReader(skel.Bytes()), reassemble.Hint{Path: obj.Hint().Path, Kind: SkeletonKind, Synthetic: true, Data: true})
	if perr := <-proved; perr != nil {
		return nil, perr
	}
	if err != nil {
		return nil, err
	}
	// Verified: blobs compared each made cell's stream with sop's compression of the very
	// plain text it wrote, and Prove every other byte, and where the streams lie, with sop's
	// layout.
	return &reassemble.Proposal{Op: sop.ID, Params: p, Inputs: []reassemble.InputSpec{in, sk}, Verified: true}, nil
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

// inflater decompresses values with zlib's inflate, about three times Go's, set up on
// first use and reused.
type inflater struct{ f *izlib.Inflater }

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
	if f.f == nil {
		var err error
		if f.f, err = izlib.NewInflater(); err != nil {
			return nil, false
		}
	}
	plain, ok := f.f.Inflate(buf[:0], v[4:], int(n))
	return plain, ok && int64(len(plain)) == n
}

func (f *inflater) close() {
	if f.f != nil {
		f.f.Close()
	}
}

// A batch is the cells that go to a worker at once: one at a time, the handoffs cost more
// than a typical small cell's work. Its bytes are bounded too, for the windows' memory.
const (
	batch      = 256
	batchBytes = 1 << 20
)

// check inflates items' streams, compresses them back with z and compares, and checks their
// md5s, each step one call for all of them: one per cell cost the scheduler more than the
// work. It returns the plain text of each item reproduced, nil for the rest, and proofs.
//
// Remembering streams proven in earlier releases would not pay: between two releases of a
// tile's UFI_NETWORK and UFI_MD, the streams found again were 19% and 37% of cells, but
// only 4% and 6% of their plain text, which is what compressing back costs.
func check(f *inflater, z *sop.Compressor, zerr error, items []item, streams *[]byte) (res, error) {
	r := res{plain: make([][]byte, len(items)), proof: make([]sop.Proof, len(items))}
	if zerr != nil {
		return r, zerr
	}
	if f.f == nil {
		var err error
		if f.f, err = izlib.NewInflater(); err != nil {
			return r, err
		}
	}
	*streams = (*streams)[:0]
	ends := make([]int64, len(items))
	maxes := make([]int64, len(items))
	for i, it := range items {
		*streams = append(*streams, it.v[4:]...)
		ends[i] = int64(len(*streams))
		if n := int64(binary.LittleEndian.Uint32(it.v)); n <= 1032*int64(len(it.v)) {
			maxes[i] = n
		} else {
			maxes[i] = -1 // past deflate's greatest ratio: inflates to nothing it can hold
		}
	}
	plains, outs := f.f.InflateEach(nil, *streams, ends, maxes)
	var ok []int // items inflating to their size
	var pends []int64
	from := int64(0)
	for i, o := range outs {
		if o < 0 {
			continue
		}
		if maxes[i] >= 0 && o-from == maxes[i] {
			ok = append(ok, i)
			pends = append(pends, o)
			r.plain[i] = plains[from:o:o]
		}
		from = o
	}
	// plains holds only reproduced items' text end to end when every item inflated; else
	// the ones that did, which is what pends marks out.
	cat := plains
	if len(ok) != len(items) {
		cat = make([]byte, 0, len(plains))
		pends = pends[:0]
		for _, i := range ok {
			cat = append(cat, r.plain[i]...)
			pends = append(pends, int64(len(cat)))
		}
	}
	made, mends, err := z.CompressEach(nil, cat, pends)
	if err != nil {
		return r, err
	}
	from = 0
	for k, i := range ok {
		it := items[i]
		stream := made[from:mends[k]]
		from = mends[k]
		if !bytes.Equal(stream, it.v[4:]) {
			r.plain[i] = nil
			continue
		}
		pr := sop.Proof{Size: uint32(len(r.plain[i])), Stream: blake3.Sum256(it.v[4:])}
		if it.sum != nil {
			if m := md5.Sum(it.v); !bytes.Equal(m[:], it.sum) {
				r.plain[i] = nil
				continue
			}
			copy(pr.MD5[:], it.sum)
		}
		r.proof[i] = pr
	}
	return r, nil
}

// item is a cell with its values.
type item struct {
	c      *sop.Cell
	v, sum []byte // the blob value, and the md5 value if any
}

// res is check's result.
type res struct {
	plain [][]byte // nil: not reproduced
	proof []sop.Proof
}

// pass is what blobs found.
type pass struct {
	raw    [][2]uint32 // cells not reproduced, as Params.Raw lists them
	cells  int         // cells tried
	proofs []sop.Proof // of the made cells, in walk order
	plain  int64       // bytes written
}

// blobs walks the tables (none raw) and writes the plain text of each cell the zlib
// settings reproduce to w in walk order: on every core a window ahead of the writer, each
// cell is inflated, compressed back with sop's Compressor and compared, and its md5 checked.
func (d *db) blobs(ctx context.Context, p sop.Params, w io.Writer) (pass, error) {
	type job struct {
		items []item
		out   chan res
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
			defer f.close()
			z, zerr := sop.NewCompressor(p.Params)
			if zerr == nil {
				defer z.Close()
			}
			var streams []byte
			for j := range jobs {
				r, err := check(&f, z, zerr, j.items, &streams)
				j.out <- r
				j.err <- err
			}
		})
	}
	walkErr := make(chan error, 1)
	cells := 0
	go func() {
		defer close(jobs)
		defer close(window)
		wk := d.walker(p, nil)
		j := &job{}
		n := 0
		send := func() error {
			j.out, j.err = make(chan res, 1), make(chan error, 1)
			select {
			case window <- j:
			case <-ctx.Done():
				return ctx.Err()
			}
			jobs <- j
			j, n = &job{}, 0
			return nil
		}
		wk.Cell = func(c *sop.Cell) error {
			it := item{c: c}
			var err error
			if it.v, err = wk.value(c, c.Blob, c.Blob+c.BlobLen); err != nil {
				return err
			}
			if c.MD5 >= 0 {
				if it.sum, err = wk.value(c, c.MD5, c.MD5+md5.Size); err != nil {
					return err
				}
			}
			j.items = append(j.items, it)
			if n += int(c.PlainSize()); len(j.items) == batch || n >= batchBytes {
				return send()
			}
			return nil
		}
		err := wk.Walk()
		if err == nil && len(j.items) > 0 {
			err = send()
		}
		cells = wk.Cells()
		walkErr <- err
	}()
	defer wg.Wait()
	defer cancel()
	var ps pass
	for j := range window {
		r, err := <-j.out, <-j.err
		if err != nil {
			return pass{}, err
		}
		size := d.pages * int64(d.ps)
		reassemble.Report(ctx, min(d.read.Load(), size), size) // the walk's pages read
		for i, b := range r.plain {
			if b == nil {
				ps.raw = append(ps.raw, [2]uint32{j.items[i].c.Page, uint32(j.items[i].c.Slot)})
				continue
			}
			if _, err := w.Write(b); err != nil {
				return pass{}, err
			}
			ps.plain += int64(len(b))
			ps.proofs = append(ps.proofs, r.proof[i])
		}
	}
	if err := <-walkErr; err != nil {
		return pass{}, err
	}
	ps.cells = cells
	slices.SortFunc(ps.raw, func(a, b [2]uint32) int {
		if a[0] != b[0] {
			return int(a[0]) - int(b[0])
		}
		return int(a[1]) - int(b[1])
	})
	return ps, ctx.Err()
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
