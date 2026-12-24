//go:build cgo

package deflate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash"
	"io"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"

	rgz "github.com/W-Floyd/go-rapidgzip"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
)

// Resumed analysis (parallel) cuts a large stream into groups at block boundaries and
// analyzes them at once: both halves of split are one thread's Huffman decode, which held an
// 18.5 GB map tar.gz to ~45 MB/s on the trial server. The CLI's -tune sets these.
var (
	// parallelWorkers is how many groups are analyzed at once; 0 analyzes in order (split).
	// Cores rather than hardware threads: on the trial server 40 workers ran no faster than
	// 20, and each holds a group's work.
	parallelWorkers atomic.Int64
	// parallelGroup is the plain text a group spans, about: groups end at the first
	// boundary past it.
	parallelGroup atomic.Int64
	// parallelLead is the least plain text a group's analysis parses first, to warm its
	// predictor: at least preflate's warm-up window (about 33 KiB).
	parallelLead atomic.Int64
)

func init() {
	parallelWorkers.Store(int64(max(1, runtime.NumCPU()/2)))
	parallelGroup.Store(64 << 20)
	parallelLead.Store(4 << 20)
}

// SetParallelGroup sets the plain text a group spans, about, and the least stream analyzed in
// groups (64 MiB), for streams begun after it, and returns what it was.
func SetParallelGroup(n int64) (old int64) { return parallelGroup.Swap(n) }

// SetParallelLead sets the least plain text a group's analysis parses before the group (4 MiB;
// at least 64 KiB, past preflate's window), for streams begun after it, and returns what it was.
func SetParallelLead(n int64) (old int64) { return parallelLead.Swap(max(n, 64<<10)) }

// SetParallelWorkers sets how many groups of a large stream are analyzed at once (half the
// CPUs; 0: the stream in order), for streams begun after it, and returns what it was.
func SetParallelWorkers(n int) (old int) { return int(parallelWorkers.Swap(int64(n))) }

// window is the plain text a group's dictionary takes from before its lead.
const window = 32 << 10

// checkpoint is a deflate block boundary: Bit bits into the stream, at Plain bytes of its
// plain text.
type checkpoint struct{ Bit, Plain uint64 }

// Counts, for tests: analyses that fell back to split, and the last one's groups.
var parallelFallbacks, parallelGroups atomic.Int64

// group is a part of the stream analyzed apart: from start to end (last: to the stream's
// end), its analysis warmed from lead, after dict.
type group struct {
	i                int
	lead, start, end checkpoint
	last             bool
	dict             []byte
	sum              []byte // blake3 of its plain text, from the inflate side
}

// result is a group's analysis: its frames, the blake3 of the plain text they cover, and
// where in the stream it stopped.
type result struct {
	frames []byte
	starts []preflate.Frame // where its frames start: Plain and Corr from the group's own
	sum    []byte
	n      int64
	err    error
	check  <-chan error // the last chunk's check, still running when the worker moved on
}

// checks finish groups' last checks behind their workers, which move on to the next group
// meanwhile: waiting held 1.6 of 20 workers idle on a 42 GB stream. Each pending check holds
// its analyzer, so at most cap(sem) are.
type checks struct {
	sem    chan struct{}
	wg     sync.WaitGroup
	verify bool // the analyzers recompress and compare each chunk
}

// behind frees a, after its last check unless r failed, and gives r that check's outcome.
func (c *checks) behind(a *preflate.Analyzer, r result) result {
	if r.err != nil {
		a.Free()
		return r
	}
	c.sem <- struct{}{}
	out := make(chan error, 1)
	r.check = out
	c.wg.Go(func() {
		err := a.Finish()
		a.Free()
		<-c.sem
		out <- err
	})
	return r
}

// firstParams is the first group's answer: its first chunk's parameters, or none.
type firstParams struct {
	p  preflate.Params
	ok bool
}

// parallel is split with both halves on many cores: go-rapidgzip inflates the stream for the
// child, and its confirmed boundaries cut the stream into groups that resumed analyzers
// analyze at once, each verifying its chunks as it goes. Frames are those of the groups in
// order; each group's plain text must hash as the child's does over the same range.
// It also returns how many groups were analyzed and matched.
func parallel(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter, verify bool, workers int, span, lead int64) (reassemble.InputSpec, []byte, preflate.Index, int, error) {
	size := obj.Size()
	// Boundaries arrive during Read, on produce's goroutine, never past the plain text read.
	var cps []checkpoint
	r, err := rgz.NewRawReaderAt(obj, size, rgz.WithWorkers(workers), rgz.WithLiveCheckpointWindows(false),
		rgz.WithLiveCheckpoints(func(c rgz.Checkpoint) {
			cps = append(cps, checkpoint{uint64(c.CompressedBit), uint64(c.Uncompressed)})
		}))
	if err != nil {
		return reassemble.InputSpec{}, nil, preflate.Index{}, 0, fmt.Errorf("%w: %w", errInflate, err)
	}
	defer r.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	groups := make(chan *group, workers)
	sums := make(chan *group, 1<<10) // every group, in order, once its plain text is hashed
	pr, pw := io.Pipe()
	var perr error
	pdone := make(chan struct{})
	go func() {
		defer close(pdone)
		defer close(groups)
		defer close(sums)
		perr = produce(ctx, r, &cps, func() {
			if end, ok := r.StreamEnd(); ok {
				reportEnd(obj, (end+7)/8)
			}
		}, pw, groups, sums, span, lead)
		pw.CloseWithError(perr)
	}()

	prog := &analyzed{t: reassemble.TaskOf(ctx), size: size}
	slots := sync.Map{} // group index -> chan result
	slot := func(i int) chan result {
		c, _ := slots.LoadOrStore(i, make(chan result, 1))
		return c.(chan result)
	}
	first := make(chan firstParams, 1)
	var fp firstParams
	fready := make(chan struct{})
	go func() {
		select {
		case fp = <-first:
		case <-ctx.Done():
		}
		close(fready)
	}()
	var wg sync.WaitGroup
	chk := &checks{sem: make(chan struct{}, workers), verify: verify}
	for range workers {
		wg.Go(func() {
			for g := range groups {
				if g.i == 0 {
					slot(0) <- analyzeFirst(ctx, prog.reader(obj, g), size, g, first, chk)
					continue
				}
				<-fready
				if !fp.ok {
					slot(g.i) <- result{err: fmt.Errorf("group %d: no parameters from the first", g.i)}
					continue
				}
				slot(g.i) <- analyzeResumed(ctx, prog.reader(obj, g), size, g, fp.p, chk)
			}
		})
	}

	// Collect in order, beside the child, checking each group's plain text against the
	// child's: the first failure stops everything.
	limit := max(minCorrections, int(maxCorrections*float64(size)))
	var frames bytes.Buffer
	var starts []preflate.Frame
	var n int64
	var aerr error
	ended, matched := false, 0
	cdone := make(chan struct{})
	go func() {
		defer close(cdone)
		for g := range sums {
			if aerr != nil || ended {
				continue
			}
			var r result
			select {
			case r = <-slot(g.i):
			case <-ctx.Done():
				aerr = ctx.Err()
				continue
			}
			if r.err == nil && r.check != nil {
				if err := <-r.check; err != nil {
					r.err = fmt.Errorf("group %d: %w", g.i, err)
				}
			}
			switch {
			case r.err != nil:
				aerr = r.err
			case !bytes.Equal(r.sum, g.sum):
				aerr = fmt.Errorf("deflate: preflate's plain text in group %d differs from the inflated", g.i)
			default:
				for _, s := range r.starts {
					s.Plain += int64(g.start.Plain)
					s.Corr += int64(frames.Len())
					starts = append(starts, s)
				}
				frames.Write(r.frames)
				n, ended = r.n, g.last
				matched = g.i + 1
				parallelGroups.Store(int64(matched))
				if frames.Len() > limit {
					aerr = fmt.Errorf("%w: past %d bytes", preflate.ErrCorrections, limit)
				}
			}
			if aerr != nil {
				cancel()
			}
		}
	}()

	child, cerr := emit.Child(pr, reassemble.Hint{Path: obj.Hint().Path})
	pr.CloseWithError(errors.New("deflate: plain text no longer read"))
	if cerr != nil {
		cancel()
	}
	<-pdone
	<-cdone
	cancel() // lets a worker waiting on parameters that never came give up
	wg.Wait()
	chk.wg.Wait()
	<-fready
	if fp.ok {
		fp.p.Free()
	}
	switch {
	case aerr != nil && !errors.Is(aerr, context.Canceled):
		return child, nil, preflate.Index{}, matched, aerr
	case perr != nil && !errors.Is(perr, context.Canceled):
		return child, nil, preflate.Index{}, matched, fmt.Errorf("%w: %w", errInflate, perr)
	case cerr != nil:
		return child, nil, preflate.Index{}, matched, cerr
	case aerr != nil:
		return child, nil, preflate.Index{}, matched, aerr
	case !ended:
		return child, nil, preflate.Index{}, matched, errors.New("deflate: the stream's last group was not analyzed")
	case n != size:
		return child, nil, preflate.Index{}, matched, fmt.Errorf("the stream ends at %d of %d bytes", n, size)
	}
	x, err := preflate.IndexOf(size, starts, frames.Bytes())
	if err != nil {
		return child, nil, x, matched, err
	}
	return child, frames.Bytes(), x, matched, nil
}

// produce copies r's plain text to w, cutting it into groups at the boundaries r appends to
// *bounds as it is read, calling ended once r ends. It holds the plain text from the last boundary hashed, or from a
// window before the lead a group starting at the latest boundary would take, whichever is
// earlier: enough to hash each group and to take the next one's dictionary. Each group goes to groups once its end is known, and to
// sums, in order, with its plain text's hash.
func produce(ctx context.Context, r io.Reader, bounds *[]checkpoint, ended func(), w io.Writer, groups, sums chan<- *group, span, lead int64) error {
	send := func(ch chan<- *group, g *group) error {
		select {
		case ch <- g:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var held []byte   // plain text from base
	var base uint64   // where held starts in the plain text
	var hashed uint64 // plain text hashed so far
	var u uint64      // plain text read
	next := 0         // the first checkpoint not yet hashed up to
	cur := &group{}
	h := reassemble.HashBLAKE3.New()
	buf := make([]byte, 1<<20)
	for {
		k, rerr := r.Read(buf)
		if k > 0 {
			if _, err := w.Write(buf[:k]); err != nil {
				return err
			}
			held = append(held, buf[:k]...)
			u += uint64(k)
		}
		eof := rerr == io.EOF
		if rerr != nil && !eof {
			return rerr
		}
		cps := *bounds
		for ; next < len(cps) && cps[next].Plain <= u; next++ {
			c := cps[next]
			if c.Plain <= hashed {
				continue
			}
			h.Write(held[hashed-base : c.Plain-base])
			hashed = c.Plain
			if int64(c.Plain-cur.start.Plain) < span {
				continue
			}
			cur.end, cur.sum = c, h.Sum(nil)
			h.Reset()
			if err := send(groups, cur); err != nil {
				return err
			}
			if err := send(sums, cur); err != nil {
				return err
			}
			nx := &group{i: cur.i + 1, start: c, lead: leadFor(cps[:next+1], c, lead)}
			from := nx.lead.Plain - min(nx.lead.Plain, window)
			if from < base {
				return fmt.Errorf("deflate: group %d's dictionary at %d is no longer held (from %d)", nx.i, from, base)
			}
			nx.dict = append([]byte(nil), held[from-base:nx.lead.Plain-base]...)
			cur = nx
		}
		if eof {
			ended()
			h.Write(held[hashed-base:])
			cur.end, cur.last, cur.sum = checkpoint{Plain: u}, true, h.Sum(nil)
			if err := send(groups, cur); err != nil {
				return err
			}
			return send(sums, cur)
		}
		keep := hashed
		if next > 0 {
			l := leadFor(cps[:next], cps[next-1], lead)
			keep = min(keep, l.Plain-min(l.Plain, window))
		}
		if keep > base+uint64(len(held))/2 && keep-base > 4<<20 {
			held = append(held[:0:0], held[keep-base:]...)
			base = keep
		}
	}
}

// analyzed reports, into the analysis's task, the compressed bytes all groups have read
// through, so that its progress counts every group rather than the first.
type analyzed struct {
	t    *reassemble.Task
	size int64
	n    atomic.Int64
}

// reader reads obj for g's analysis, counting what it reads in order through g's range.
func (p *analyzed) reader(obj io.ReaderAt, g *group) io.ReaderAt {
	if p.t == nil {
		return obj
	}
	end := p.size
	if !g.last {
		end = int64(g.end.Bit / 8)
	}
	return &groupReader{r: obj, p: p, frontier: int64(g.start.Bit / 8), end: end}
}

type groupReader struct {
	r             io.ReaderAt
	p             *analyzed
	mu            sync.Mutex
	frontier, end int64
}

func (r *groupReader) ReadAt(b []byte, off int64) (int, error) {
	n, err := r.r.ReadAt(b, off)
	r.mu.Lock()
	var d int64
	if off <= r.frontier {
		f := min(max(r.frontier, off+int64(n)), r.end)
		d, r.frontier = max(0, f-r.frontier), max(r.frontier, f)
	}
	r.mu.Unlock()
	if d > 0 {
		r.p.t.Set(min(r.p.n.Add(d), r.p.size), r.p.size)
	}
	return n, err
}

// leadFor is the last of cps at least lead before c, or the first. cps are in stream
// order: a scan from the start, made for every MiB produce read, held a 42 GB stream's groups
// up.
func leadFor(cps []checkpoint, c checkpoint, lead int64) checkpoint {
	if int64(c.Plain) < lead {
		return cps[0]
	}
	limit := c.Plain - uint64(lead)
	k := sort.Search(len(cps), func(i int) bool { return cps[i].Plain > limit })
	return cps[max(k-1, 0)]
}

// analyzeFirst analyzes the first group from the stream's start, sending first its first
// chunk's parameters as soon as they are known, or none if it never gets that far.
func analyzeFirst(ctx context.Context, obj io.ReaderAt, size int64, g *group, first chan<- firstParams, chk *checks) result {
	a := preflate.NewAnalyzer(chk.verify, false)
	var frames bytes.Buffer
	plain := &paramsWriter{h: reassemble.HashBLAKE3.New(), a: a, first: first}
	end, skip := int64(g.end.Bit/8), uint(g.end.Bit%8)
	if g.last {
		end = -1
	}
	var starts []preflate.Frame
	n, done, err := a.Range(obj, size, 0, end, skip, &frames, plain, &starts)
	if !plain.sent {
		p, ok := a.Params()
		first <- firstParams{p, ok}
	}
	if err == nil && g.last && !done {
		err = errors.New("deflate: the stream did not end")
	}
	return chk.behind(a, result{frames: frames.Bytes(), starts: starts, sum: plain.h.Sum(nil), n: n, err: err})
}

// paramsWriter hashes plain text and, once the analyzer has parameters (after its first
// chunk, whose plain text Range writes once it is analyzed), sends them on.
type paramsWriter struct {
	h     hash.Hash
	a     *preflate.Analyzer
	first chan<- firstParams
	sent  bool
}

func (w *paramsWriter) Write(p []byte) (int, error) {
	if !w.sent {
		if pr, ok := w.a.Params(); ok {
			w.first <- firstParams{pr, true}
			w.sent = true
		}
	}
	return w.h.Write(p)
}

// analyzeResumed analyzes a group after the first: warmed from its lead, then to its end.
func analyzeResumed(ctx context.Context, obj io.ReaderAt, size int64, g *group, p preflate.Params, chk *checks) result {
	if err := ctx.Err(); err != nil {
		return result{err: err}
	}
	a := preflate.Resume(p, chk.verify, false, g.dict, g.lead.Plain, uint(g.lead.Bit%8))
	handed := false
	defer func() {
		if !handed {
			a.Free()
		}
	}()
	leadByte, startByte := int64(g.lead.Bit/8), int64(g.start.Bit/8)
	lead := make([]byte, startByte+int64(min(g.start.Bit%8, 1))-leadByte)
	if _, err := obj.ReadAt(lead, leadByte); err != nil && err != io.EOF {
		return result{err: err}
	}
	k, err := a.Warm(lead)
	if err != nil {
		return result{err: fmt.Errorf("group %d: warming: %w", g.i, err)}
	}
	if leadByte+int64(k) != startByte || a.SkipBits() != uint(g.start.Bit%8) {
		return result{err: fmt.Errorf("group %d: warming ended at byte %d bit %d, not at bit %d", g.i, leadByte+int64(k), a.SkipBits(), g.start.Bit)}
	}
	var frames bytes.Buffer
	h := reassemble.HashBLAKE3.New()
	end, skip := int64(g.end.Bit/8), uint(g.end.Bit%8)
	if g.last {
		end = -1
	}
	var starts []preflate.Frame
	n, done, err := a.Range(obj, size, startByte, end, skip, &frames, h, &starts)
	if err == nil && g.last && !done {
		err = errors.New("deflate: the stream did not end")
	}
	if err != nil {
		err = fmt.Errorf("group %d: %w", g.i, err)
	}
	handed = true
	return chk.behind(a, result{frames: frames.Bytes(), starts: starts, sum: h.Sum(nil), n: n, err: err})
}
