package zlibseq

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/ops/zlibseq"
)

// Kinds of the children that are not files, which pack finds bases by.
const (
	KindRest  = "zlibseq-rest"
	KindIndex = "zlibseq-index"
)

const (
	// maxRatio is the most a file may inflate: past it, storing what it holds could take the
	// disk for a file already small.
	maxRatio = 64
	// maxRaw is the share of streams the zlib settings may miss, past minRaw of them: each
	// is kept as well as its plain text.
	maxRaw = 0.1
	minRaw = 16

	samples   = 16
	readBytes = 1 << 20 // of streams, read and worked through together
	jobPlain  = 8 << 20 // past which they are fewer: some inflate 1000 times
)

// span is a stream of n bytes at off, of plain bytes inflated.
type span struct{ off, n, plain int64 }

var errNotStream = errors.New("not one zlib stream of its block")

// settingsOf finds the zlib settings that give back most of the first spans.
func settingsOf(r io.ReaderAt, spans []span) (zlib.Params, error) {
	f, err := zlib.NewInflater()
	if err != nil {
		return zlib.Params{}, err
	}
	defer f.Close()
	type pair struct{ stream, plain []byte }
	var ps []pair
	for i, s := range spans[:min(len(spans), samples)] {
		b := make([]byte, s.n)
		if err := readAt(r, b, s.off); err != nil {
			return zlib.Params{}, err
		}
		p, ok := f.Inflate(nil, b, int(s.plain))
		if !ok || int64(len(p)) != s.plain {
			return zlib.Params{}, fmt.Errorf("stream %d: %w", i, errNotStream)
		}
		ps = append(ps, pair{b, p})
	}
	for _, c := range zlib.Candidates(int(ps[0].stream[0]>>4) + 8) {
		n := 0
		for _, p := range ps {
			_, ok, err := zlib.Identify(p.stream, p.plain, []zlib.Params{c})
			if err != nil {
				return zlib.Params{}, err
			}
			if ok {
				n++
			}
		}
		if 2*n > len(ps) {
			return c, nil
		}
	}
	return zlib.Params{}, errors.New("no zlib settings give back its streams")
}

// worker is what one core decompresses and compresses with.
type worker struct {
	inf *zlib.Inflater
	def *zlib.Deflater
	buf []byte // a stream's plain text, for find
}

func newWorker(p zlib.Params) (*worker, error) {
	inf, err := zlib.NewInflater()
	if err != nil {
		return nil, err
	}
	def, err := zlib.NewDeflater(p)
	if err != nil {
		inf.Close()
		return nil, err
	}
	return &worker{inf: inf, def: def}, nil
}

func (w *worker) Close() { w.inf.Close(); w.def.Close() }

// ordered runs work on each of n jobs, on every core each with a worker of its own, and done
// on what it gives, in order.
func ordered[T any](ctx context.Context, p zlib.Params, n int, work func(w *worker, i int) (T, error), done func(i int, v T) error) error {
	type result struct {
		v   T
		err error
	}
	type job struct {
		i   int
		out chan result
	}
	ctx, cancel := context.WithCancel(ctx)
	workers := min(runtime.GOMAXPROCS(0), n)
	jobs := make(chan job)
	order := make(chan job, 2*workers)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	for range workers {
		wg.Go(func() {
			w, werr := newWorker(p)
			if werr == nil {
				defer w.Close()
			}
			for j := range jobs {
				r := result{err: cmp.Or(werr, ctx.Err())}
				if r.err == nil {
					r.v, r.err = work(w, j.i)
				}
				j.out <- r
			}
		})
	}
	wg.Go(func() {
		defer close(jobs)
		defer close(order)
		for i := range n {
			j := job{i, make(chan result, 1)}
			select {
			case order <- j:
			case <-ctx.Done():
				return
			}
			jobs <- j
		}
	})
	for j := range order {
		r := <-j.out
		if r.err != nil {
			return r.err
		}
		if err := done(j.i, r.v); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// inflateSpans writes the plain text of spans, which are in order, to w, and returns the index
// by which zlibseq, with p, builds r from it. Unless they are scan's, only zeros may be between
// them, and each stream is compressed again and compared, one that differs left to the residue.
func inflateSpans(ctx context.Context, r io.ReaderAt, spans []span, p zlib.Params, strict bool, w io.Writer) ([]byte, error) {
	var jobs [][]span
	for from, i, plain := 0, 1, spans[0].plain; i <= len(spans); i++ {
		if i == len(spans) || spans[i].off+spans[i].n-spans[from].off > readBytes || plain+spans[i].plain > jobPlain {
			jobs = append(jobs, spans[from:i])
			from, plain = i, 0
		}
		if i < len(spans) {
			plain += spans[i].plain
		}
	}
	type result struct {
		plain []byte
		same  []bool
	}
	var index []byte
	var at, gap, raw int64 // of the file laid out, of it since the last stream
	total := spans[len(spans)-1]
	err := ordered(ctx, p, len(jobs), func(w *worker, i int) (res result, err error) {
		ss := jobs[i]
		lo, hi := ss[0].off, ss[len(ss)-1].off+ss[len(ss)-1].n
		b := make([]byte, hi-lo)
		if err := readAt(r, b, lo); err != nil {
			return res, err
		}
		packed := make([]byte, 0, len(b))
		ends, maxes := make([]int64, len(ss)), make([]int64, len(ss))
		pos := int64(0)
		for k, s := range ss {
			if strict && len(bytes.Trim(b[pos:s.off-lo], "\x00")) > 0 {
				return res, fmt.Errorf("bytes other than zeros before the stream at %d", s.off)
			}
			pos = s.off - lo + s.n
			packed = append(packed, b[s.off-lo:pos]...)
			ends[k], maxes[k] = int64(len(packed)), s.plain
		}
		var outs []int64
		res.plain, outs = w.inf.InflateEach(nil, packed, ends, maxes)
		want := int64(0)
		for k, s := range ss {
			if want += s.plain; outs[k] != want {
				return res, fmt.Errorf("the stream at %d: %w", s.off, errNotStream)
			}
		}
		if !strict {
			return res, nil
		}
		made, mends, err := w.def.DeflateEach(b[:0], res.plain, outs)
		if err != nil {
			return res, err
		}
		res.same = make([]bool, len(ss))
		from, mfrom := int64(0), int64(0)
		for k := range ss {
			res.same[k] = bytes.Equal(made[mfrom:mends[k]], packed[from:ends[k]])
			from, mfrom = ends[k], mends[k]
		}
		return res, nil
	}, func(i int, res result) error {
		for k, s := range jobs[i] {
			gap += s.off - at
			at = s.off + s.n
			e := zlibseq.Stream{Gap: gap, Plain: s.plain, Len: s.n}
			gap = 0
			if strict && !res.same[k] {
				e.Len, gap = 0, s.n
				raw++
			}
			index = zlibseq.AppendStream(index, e)
		}
		if _, err := w.Write(res.plain); err != nil {
			return err
		}
		reassemble.Report(ctx, at, total.off+total.n)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if raw > minRaw && float64(raw) > maxRaw*float64(len(spans)) {
		return nil, fmt.Errorf("zlib %+v gives back only %d of %d streams", p, int64(len(spans))-raw, len(spans))
	}
	return index, nil
}

// propose is the proposal of obj by its streams' plain text and index.
func propose(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter, p zlib.Params, plain reassemble.InputSpec, index []byte) (*reassemble.Proposal, error) {
	if len(index) > zlibseq.MaxIndex {
		return nil, fmt.Errorf("an index of %d bytes", len(index))
	}
	data := func(r io.Reader, kind string) (reassemble.InputSpec, error) {
		head, err := io.ReadAll(io.LimitReader(r, reassemble.MaxInline+1))
		if err != nil {
			return reassemble.InputSpec{}, err
		}
		if len(head) <= reassemble.MaxInline {
			return emit.Data(head)
		}
		return emit.Child(io.MultiReader(bytes.NewReader(head), r), reassemble.Hint{Path: obj.Hint().Path, Kind: kind, Synthetic: true, Data: true})
	}
	rest, err := data(&restReader{r: bufio.NewReaderSize(ctxReader{ctx, io.NewSectionReader(obj, 0, obj.Size())}, readBytes), index: index}, KindRest)
	if err != nil {
		return nil, err
	}
	ix, err := data(bytes.NewReader(index), KindIndex)
	if err != nil {
		return nil, err
	}
	// Verified: each stream of the index is the op's own compression of the very plain text
	// given, compared, and the residue is every other byte, read by that index as the op lays
	// them out.
	return &reassemble.Proposal{Op: zlibseq.ID, Params: p, Inputs: []reassemble.InputSpec{plain, rest, ix}, Verified: true}, nil
}

// restReader reads what of r is outside index's streams: the residue.
type restReader struct {
	r     *bufio.Reader
	index []byte
	gap   int64 // of it, left before the stream
	skip  int64 // the stream's bytes
	last  bool  // the bytes after the last stream
}

func (x *restReader) Read(p []byte) (int, error) {
	for x.gap == 0 && !x.last {
		if _, err := x.r.Discard(int(x.skip)); err != nil {
			return 0, err
		}
		if x.skip = 0; len(x.index) == 0 {
			x.last = true
			break
		}
		var v [3]int64
		for i := range v {
			n, k := binary.Uvarint(x.index)
			v[i], x.index = int64(n), x.index[k:]
		}
		x.gap, x.skip = v[0], v[2]
	}
	if !x.last {
		p = p[:min(int64(len(p)), x.gap)]
	}
	n, err := x.r.Read(p)
	if !x.last {
		x.gap -= int64(n)
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
	}
	return n, err
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// readAt fills p.
func readAt(r io.ReaderAt, p []byte, off int64) error {
	if n, err := r.ReadAt(p, off); n < len(p) {
		return cmp.Or(err, io.ErrUnexpectedEOF)
	}
	return nil
}
