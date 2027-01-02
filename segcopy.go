package reassemble

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"iter"
	"math"
	"slices"
	"sort"
	"sync/atomic"
)

// maxStreams is how many inputs built on demand CopySegments streams at once. Each open
// stream is a build paused mid-way, holding what its op holds (a preflate frame is up to
// 64 MiB); an input first wanted while all are open is built to scratch space instead.
const maxStreams = 64

// CopySegments writes segs, in order, from inputs: what a Layout op builds. An input built
// on demand is read once from its start, as a stream, less long stretches no segment wants
// (SetSkipGap); bytes of it that a later segment wants after the stream has passed them are
// kept aside in env's scratch space as they pass. Each input is let go after its last segment,
// so its stream, scratch and open blob do not outlive their use.
func CopySegments(ctx context.Context, env Env, inputs []Input, segs []Segment, w io.Writer) (err error) {
	st, firsts, err := planSegments(ctx, inputs, segs)
	if err != nil {
		return err
	}
	defer func() {
		for _, s := range st {
			if s != nil {
				if rerr := s.release(); err == nil {
					err = rerr
				}
			}
		}
	}()
	buf, free := Buffer(256 << 10)
	defer free()
	sizes := make([]int64, len(firsts)+1) // of firsts before each
	for i, f := range firsts {
		sizes[i+1] = sizes[i] + inputs[f.input].Size()
	}
	cm := layChunks(ctx, len(segs), func(i int) int64 { return segs[i].Len })
	if cm != nil {
		placeInputs(ctx, inputs, len(segs), func(i int) (int, int64) { return int(segs[i].Input), segs[i].Len })
	}
	ahead, cur := 0, -1 // firsts opened, and the latest of them begun
	for k, sg := range segs {
		if err := ctx.Err(); err != nil {
			return err
		}
		for cur+1 < len(firsts) && firsts[cur+1].seg <= k {
			cur++
		}
		for ; buildAhead.Load() > 0 && ahead < len(firsts) &&
			aheadOK(ahead-cur, sizes[ahead]-sizes[cur+1], inputs[firsts[ahead].input].Size()); ahead++ {
			if s := st[firsts[ahead].input]; s.r == nil && !s.done {
				if err := s.open(ctx, env, true); err != nil {
					return err
				}
				if i := firsts[ahead].seg; i > k { // else copied, or about to be
					cm.set(i, ChunkActive)
				}
			}
		}
		cm.set(k, ChunkActive)
		if sg.Input < 0 {
			if err := writeZeroes(w, sg.Len); err != nil {
				return err
			}
			cm.set(k, ChunkDone)
			continue
		}
		s := st[sg.Input]
		if err := s.copy(env, w, sg.Off, sg.Off+sg.Len, buf); err != nil {
			return fmt.Errorf("input %d [%d, +%d): %w", sg.Input, sg.Off, sg.Len, err)
		}
		cm.set(k, ChunkDone)
		if s.last == k {
			if err := s.release(); err != nil {
				return err
			}
		}
	}
	return nil
}

// CopySegmentsRange writes [off, off+n) of what segs lays out, in output order: each piece
// from its input's OpenRange, or zeros. Pieces of one input that lie next to each other in
// it are read as one range. An input read in more than one piece is opened once with
// ReaderAt and read at random, as CopySegments does for an input it cannot stream: an
// OpenRange per piece would rebuild an input built on demand once per piece. Built inputs
// read in one piece are opened aheadInputs pieces ahead of the one being read, as
// CopySegments opens its streams. The caller has cut [off, off+n) to the segments' total,
// as Archive.OpenRange does. The ReaderAt an input read in more than one piece is opened
// with is not closed here: the caller lets go of the inputs it passed, as CopySegments'
// caller does. An Input whose ReaderAt returns a fresh unshared reader per call would have
// one leak per fragmented input.
func CopySegmentsRange(ctx context.Context, inputs []Input, segs []Segment, off, n int64, w io.Writer) (err error) {
	if off < 0 || n < 0 {
		return fmt.Errorf("reassemble: negative range [%d, +%d)", off, n)
	}
	if off > math.MaxInt64-n { // off+n would wrap, and cutSegments would cut to nothing
		return fmt.Errorf("reassemble: range [%d, +%d) overflows int64", off, n)
	}
	pieces := cutSegments(segs, off, n)
	// segs should tile the output, so the pieces should cover the range whole; a Layout
	// op that leaves a gap would otherwise write short and return nil.
	var total int64
	for i := range pieces {
		total += pieces[i].n
	}
	if total != n {
		return fmt.Errorf("reassemble: segments cover %d of the %d bytes in [%d, +%d)", total, n, off, n)
	}
	if a := sequential(ctx); a != nil {
		cut := make([]Segment, len(pieces))
		for i, p := range pieces {
			cut[i] = Segment{Input: int64(p.input), Off: p.off, Len: p.n}
		}
		return CopySegments(ctx, a, inputs, cut, w)
	}
	defer func() {
		for i := range pieces {
			if pieces[i].r != nil {
				if cerr := pieces[i].r.Close(); err == nil {
					err = cerr
				}
			}
		}
	}()
	buf, free := Buffer(256 << 10)
	defer free()
	// An input read in more than one piece is opened once with ReaderAt, not once per
	// piece: each OpenRange of an input built on demand is a fresh build of it.
	reads := make(map[int]int)
	for i := range pieces {
		if in := pieces[i].input; in >= 0 {
			reads[in]++
		}
	}
	ras := make(map[int]io.ReaderAt)
	sizes := make([]int64, len(pieces)+1) // of pieces before each
	for i, p := range pieces {
		sizes[i+1] = sizes[i] + p.n
	}
	cm := layChunks(ctx, len(pieces), func(i int) int64 { return pieces[i].n })
	if cm != nil {
		placeInputs(ctx, inputs, len(pieces), func(i int) (int, int64) { return pieces[i].input, pieces[i].n })
	}
	ahead := 0
	for k := range pieces {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := &pieces[k]
		cm.set(k, ChunkActive)
		if p.input < 0 {
			if err := writeZeroes(w, p.n); err != nil {
				return err
			}
			cm.set(k, ChunkDone)
			continue
		}
		// A stored input read in many pieces is still opened once: each open is a lookup and
		// a file open, which across a tar's headers blob cost several times the build.
		if in := inputs[p.input]; in.Stored() && reads[p.input] <= 1 {
			if p.r, err = in.OpenRange(p.off, p.n); err != nil {
				return fmt.Errorf("input %d [%d, +%d): %w", p.input, p.off, p.n, err)
			}
		} else if reads[p.input] > 1 {
			ra, ok := ras[p.input]
			if !ok {
				var rerr error
				if ra, rerr = in.ReaderAt(); rerr != nil {
					return fmt.Errorf("input %d [%d, +%d): %w", p.input, p.off, p.n, rerr)
				}
				ras[p.input] = ra
			}
			if cerr := copySection(w, ra, p.off, p.n, buf); cerr != nil {
				return fmt.Errorf("input %d [%d, +%d): %w", p.input, p.off, p.n, cerr)
			}
			cm.set(k, ChunkDone)
			continue
		} else {
			ahead = max(ahead, k) // build-ahead may have been 0: pieces copied then are not opened again
			for buildAhead.Load() > 0 && ahead < len(pieces) && aheadOK(ahead-k, sizes[ahead]-sizes[min(ahead, k+1)], pieces[ahead].n) {
				q := &pieces[ahead]
				if q.r == nil && q.input >= 0 && !inputs[q.input].Stored() && reads[q.input] <= 1 {
					r, oerr := inputs[q.input].OpenRange(q.off, q.n)
					if oerr != nil {
						return fmt.Errorf("input %d [%d, +%d): %w", q.input, q.off, q.n, oerr)
					}
					q.r = newAheadReader(ctx, r, q.n)
					cm.set(ahead, ChunkActive)
				}
				ahead++
			}
			if p.r == nil {
				if p.r, err = in.OpenRange(p.off, p.n); err != nil {
					return fmt.Errorf("input %d [%d, +%d): %w", p.input, p.off, p.n, err)
				}
			}
		}
		got, cerr := io.CopyBuffer(w, p.r, buf)
		if cerr == nil && got != p.n {
			cerr = io.ErrUnexpectedEOF
		}
		// Close the piece whatever happened: a piece left open on an error is a build
		// goroutine blocked on a full pipe (pipeReader's Close waits it out) or an
		// ahead reader's goroutine parked on its budget, and clearing p.r below would
		// hide it from the deferred close.
		if err := p.r.Close(); cerr == nil {
			cerr = err
		}
		p.r = nil
		if cerr != nil {
			return fmt.Errorf("input %d [%d, +%d): %w", p.input, p.off, p.n, cerr)
		}
		cm.set(k, ChunkDone)
	}
	return nil
}

// placeInputs has the builds of inputs shown where in the output they go, from the first of its n
// segments that reads each to the last, now for those to come. seg gives a segment's input and length.
func placeInputs(ctx context.Context, inputs []Input, n int, seg func(i int) (input int, n int64)) {
	at := map[*nodeInput]span{}
	var off int64
	for i := range n {
		k, size := seg(i)
		if k >= 0 {
			if in, ok := inputs[k].(*nodeInput); ok && in.Size() >= in.a.shownMin() && TaskOf(in.ctx) == TaskOf(ctx) { // others have no task
				s, ok := at[in]
				if !ok {
					s.start = off
				}
				at[in] = span{s.start, off + size}
			}
		}
		off += size
	}
	placeAt(ctx, at)
}

func placeAt(ctx context.Context, at map[*nodeInput]span) {
	if t := TaskOf(ctx); t != nil {
		t.layGhosts(at)
	}
	for in, s := range at {
		in.ctx = placeIn(in.ctx, s.start, s.end-s.start)
	}
}

// PlaceInputs has the builds of inputs shown where in the output of ctx's build what is made of them
// goes, for an op that does not copy them there (CopySegments): one that compresses them, say. made
// gives the output in order, as an input, or -1, and how many bytes come of it. Call it before inputs
// are read. An input most of whose span others fill is not shown: it is at no one place.
func PlaceInputs(ctx context.Context, inputs []Input, made iter.Seq2[int, int64]) {
	t := TaskOf(ctx)
	if t == nil || findTotal(t) < t.a.shownMin() {
		return
	}
	at, of := map[*nodeInput]span{}, map[*nodeInput]int64{}
	var off int64
	for k, n := range made {
		if k >= 0 {
			if in, ok := inputs[k].(*nodeInput); ok && in.Size() >= in.a.shownMin() && TaskOf(in.ctx) == t {
				s, ok := at[in]
				if !ok {
					s.start = off
				}
				at[in] = span{s.start, off + n}
				of[in] += n
			}
		}
		off += n
	}
	// One chunk, written as far as the build is: with none, an input at no place is shown as all of it.
	m := layChunks(ctx, 1, func(int) int64 { return off })
	if m == nil {
		return
	}
	m.set(0, ChunkActive)
	for in, s := range at {
		if of[in] < s.len()/2 {
			delete(at, in)
		}
	}
	placeAt(ctx, at)
}

// piece is a run of one input's bytes within a range, or zeros (input -1).
type piece struct {
	input  int
	off, n int64
	r      io.ReadCloser
}

// cutSegments cuts segs, in output order, to [off, off+n): the pieces that overlap the
// range, shifted into it, with consecutive pieces of one input that lie next to each other
// in it merged into one.
func cutSegments(segs []Segment, off, n int64) []piece {
	end := off + n
	var out []piece
	var pos int64 // segs' position in the output
	for _, sg := range segs {
		sEnd := pos + sg.Len
		if sEnd <= off || pos >= end { // wholly before or after the range
			pos = sEnd
			continue
		}
		pOff, pEnd := max(pos, off)-pos, min(sEnd, end)-pos
		if sg.Input < 0 {
			out = append(out, piece{-1, 0, pEnd - pOff, nil})
		} else {
			out = append(out, piece{int(sg.Input), sg.Off + pOff, pEnd - pOff, nil})
		}
		pos = sEnd
	}
	if len(out) == 0 {
		return nil
	}
	// Consecutive pieces are adjacent in the output: segs tile it and the range is
	// contiguous, so a segment between two overlapping ones must overlap too.
	merged := out[:1]
	for _, p := range out[1:] {
		if l := &merged[len(merged)-1]; p.input == l.input && (p.input < 0 || l.off+l.n == p.off) {
			l.n += p.n
			continue
		}
		merged = append(merged, p)
	}
	return merged
}

type span struct{ start, end int64 }

// segInput is how CopySegments reads one input.
type segInput struct {
	in     Input
	stored bool // in's, asked once: of one that cannot be had it is a failed lookup
	last   int  // index of the last segment reading it
	stream bool // read through Open; otherwise ReaderAt
	// runs is all that is read of it, sorted and apart; once open, what the stream has yet to
	// give, the first being read.
	runs []span
	// saved is what of the stream is read again once passed: sorted, disjoint, and each
	// later read lies within one span.
	saved []span

	r       io.ReadCloser
	ahead   context.Context // set if the stream is read ahead
	pos     int64
	next    int // first span of saved not yet all in spool
	spool   TempFile
	spoolAt []int64 // where each span of saved starts in spool
	ra      io.ReaderAt
	done    bool
}

// first is where an input streamed is first read.
type first struct{ input, seg int }

// planSegments decides how each input is read, simulating the streams to find what each
// must keep aside, and lists the inputs streamed in the order they are first read.
func planSegments(ctx context.Context, inputs []Input, segs []Segment) ([]*segInput, []first, error) {
	st := make([]*segInput, len(inputs))
	for k, sg := range segs {
		if sg.Input < 0 {
			continue
		}
		s := st[sg.Input]
		if s == nil {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			s = &segInput{in: inputs[sg.Input], stored: inputs[sg.Input].Stored()}
			st[sg.Input] = s
		}
		if sg.Len > 0 && !s.stored {
			s.runs = append(s.runs, span{sg.Off, sg.Off + sg.Len})
		}
		s.last = k
	}
	open := 0
	seen := make([]bool, len(inputs))
	var firsts []first
	for k, sg := range segs {
		if sg.Input < 0 || st[sg.Input].stored {
			continue
		}
		s := st[sg.Input]
		if !seen[sg.Input] {
			seen[sg.Input] = true
			if s.stream = open < maxStreams; s.stream {
				open++
				firsts = append(firsts, first{int(sg.Input), k})
			}
		}
		if !s.stream {
			continue
		}
		end := sg.Off + sg.Len
		if sg.Off < s.pos {
			s.saved = append(s.saved, span{sg.Off, min(end, s.pos)})
		}
		s.pos = max(s.pos, end)
		if s.last == k {
			open--
		}
	}
	for _, s := range st {
		if s == nil {
			continue
		}
		s.pos = 0
		s.runs = union(s.runs, 0)
		if len(s.saved) == 0 {
			continue
		}
		s.saved = union(s.saved, 0)
		s.spoolAt = make([]int64, len(s.saved))
		var at int64
		for i, x := range s.saved {
			s.spoolAt[i] = at
			at += x.end - x.start
		}
	}
	return st, firsts, ctx.Err()
}

// union sorts spans and merges those no more than gap apart, in place.
func union(spans []span, gap int64) []span {
	if len(spans) == 0 {
		return nil
	}
	slices.SortFunc(spans, func(a, b span) int { return cmp.Compare(a.start, b.start) })
	out := spans[:1]
	for _, x := range spans[1:] {
		if l := &out[len(out)-1]; x.start-l.end <= gap {
			l.end = max(l.end, x.end)
		} else {
			out = append(out, x)
		}
	}
	return out
}

// skipGap is the gap from which what a stream passes is not built, of an input laid out from
// blobs and delta chunks. Two tars of delta chunks 4-5 levels deep read 12.2 and 8.8 GB with
// 1 MiB, 12.0 and 8.7 with 0 but in more reads, 19.1 and 10.6 with 16 MiB. The CLI's -tune
// skip-gap sets it.
var skipGap atomic.Int64

// skipGapOp is skipGap within what any other Ranged op builds: a range starts from a
// checkpoint or a frame, on one core, where the stream goes on over all. Ranges of a deflate
// stream took 40 ms each and the whole 240 MB/s, so that runs 2 MiB apart took 4 times as long
// as the stream. The CLI's -tune skip-gap-op sets it.
var skipGapOp atomic.Int64

func init() {
	skipGap.Store(1 << 20)
	skipGapOp.Store(16 << 20)
}

// SetSkipGap sets how many bytes nothing wants, between those a build reads of an input built
// on demand, are worth not building (1 MiB; 0: any), and returns what it was. It is process-wide,
// and may be set while builds run, as may SetSkipGapOp.
func SetSkipGap(n int64) (old int64) { return skipGap.Swap(n) }

// SetSkipGapOp is SetSkipGap within what an op costly to start midway builds, such as a
// deflate stream (16 MiB), where the larger of the two holds.
func SetSkipGapOp(n int64) (old int64) { return skipGapOp.Swap(n) }

// slowOp is the throughput under which an op's output is never cut: xz's ranges take seconds
// to start.
const slowOp = 10e6

// cutGap is the least gap between ranges of n worth not building, by the ops it is built by:
// one inside an input of its size or more there cannot be, so an input that is only built from
// its start is never read twice.
func cutGap(ctx context.Context, n *node) int64 {
	return max(skipGap.Load(), inputGap(ctx, n, skipGapOp.Load(), map[*node]int64{}))
}

func inputGap(ctx context.Context, n *node, opGap int64, seen map[*node]int64) int64 {
	if g, ok := seen[n]; ok {
		return g
	}
	seen[n] = 0
	if n.blob || n.isHeld() || n.provisional || isChunk(n) {
		return 0
	}
	g := n.size
	if _, ok := n.op.(Ranged); ok && n.recipe != nil && n.op.Estimate().Throughput >= slowOp {
		var in int64
		for i, c := range n.inputs {
			sp := n.recipe.Inputs[i]
			if sp.Ref == nil {
				continue
			}
			if c == nil && sp.Size() > opGap { // planned lazily: smaller ones are not worth choosing now
				var err error
				if c, err = n.input(ctx, i); err != nil {
					in = n.size
					break
				}
			}
			if c == nil {
				in = max(in, sp.Size())
			} else {
				in = max(in, inputGap(ctx, c, opGap, seen))
			}
		}
		if _, ok := n.op.(Layout); ok {
			g = min(g, in)
		} else if in <= opGap {
			g = min(g, opGap)
		}
	}
	seen[n] = g
	return g
}

// part cuts runs to those worth building apart, and is whether to build only them of the
// stream: each of a tar's members cut from what a gzip of it inflates to would otherwise
// inflate all before it. Most of an input is read whole, which ops build on more cores than a
// range.
func (s *segInput) part() bool {
	ni, ok := s.in.(*nodeInput)
	if !ok || innerChecks(ni.ctx) {
		return false
	}
	n, err := ni.node()
	if err != nil {
		return false
	}
	if _, ok := n.op.(Ranged); !ok {
		return false
	}
	if s.runs = union(s.runs, skipGap.Load()); len(s.runs) > 1 {
		s.runs = union(s.runs, cutGap(ni.ctx, n))
	}
	if len(s.runs) > 1 && slices.ContainsFunc(s.runs, func(r span) bool { return wholeForRange(ni.ctx, n, r.start, r.end-r.start) }) {
		s.runs = union(s.runs, math.MaxInt64)
	}
	if sequential(ni.ctx) != nil { // whose long ranges use every core too
		return s.runs[0].start > 0 || len(s.runs) > 1
	}
	var want int64
	for _, r := range s.runs {
		want += r.end - r.start
	}
	return 2*want <= ni.Size()
}

// open starts reading the stream, ahead of its first read if ahead.
func (s *segInput) open(ctx context.Context, env Env, ahead bool) error {
	if ahead {
		s.ahead = ctx
	}
	if len(s.runs) == 0 { // segments of no bytes
		return nil
	}
	if len(s.saved) > 0 {
		var err error
		if s.spool, err = env.CreateTemp(); err != nil {
			return err
		}
	}
	if s.part() {
		return s.openRun()
	}
	if ok, err := s.openShared(); ok || err != nil {
		return err
	}
	r, err := s.in.Open()
	if err != nil {
		return err
	}
	s.runs = []span{{0, s.in.Size()}}
	s.start(r)
	return nil
}

// openShared starts reading runs, and what is between them, from a build of the input that others
// read too, if its op builds no range and most of it is not wanted: the windows of a chunked delta,
// some at once, each built their base from its start, and the base of that base as often again for
// each. Not of one no larger than a delta chunk, whose file costs more than building it again.
func (s *segInput) openShared() (bool, error) {
	ni, ok := s.in.(*nodeInput)
	if !ok || innerChecks(ni.ctx) || ni.Size() <= deltaChunk {
		return false, nil
	}
	x := span{s.runs[0].start, 0}
	var want int64
	for _, r := range s.runs {
		want += r.end - r.start
		x.end = max(x.end, r.end)
	}
	if 2*want > ni.Size() {
		return false, nil
	}
	n, err := ni.node()
	if err != nil {
		return false, err
	}
	if _, ok := n.op.(Ranged); ok || n.blob || n.isHeld() || n.provisional {
		return false, nil
	}
	g, release, err := ni.a.attachGated(ni.ctx, n, true, true)
	if g == nil || err != nil { // nil: it would wait for itself
		return false, err
	}
	s.runs, s.pos = []span{x}, x.start
	s.start(&sharedReader{io.NewSectionReader(g.reader(ni.ctx), x.start, x.end-x.start), release})
	return true, nil
}

// openRun starts reading the first of runs.
func (s *segInput) openRun() error {
	x := s.runs[0]
	r, err := s.in.(*nodeInput).inRun().OpenRange(x.start, x.end-x.start)
	if err != nil {
		return err
	}
	s.pos = x.start
	s.start(r)
	return nil
}

type runKey struct{}

// inRun is the input as read for runs: if the build cache cannot hold it, a delta chunk one
// starts or ends in is built for it alone, not into a file that would be dropped before the next
// reader of it. Making and removing the files took longer than the builds.
func (in *nodeInput) inRun() *nodeInput {
	if in.Size() <= in.a.BuildCache().Max {
		return in
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	return &nodeInput{a: in.a, ctx: context.WithValue(in.ctx, runKey{}, true), n: in.n, of: in.of, i: in.i}
}

// start has r give the first of runs.
func (s *segInput) start(r io.ReadCloser) {
	if s.ahead != nil {
		r = newAheadReader(s.ahead, r, s.runs[0].end-s.runs[0].start)
	}
	s.r = r
}

// copy writes input bytes [off, end) to w.
func (s *segInput) copy(env Env, w io.Writer, off, end int64, buf []byte) error {
	if !s.stream {
		if s.ra == nil {
			ra, err := s.in.ReaderAt()
			if err != nil {
				return err
			}
			s.ra = ra
		}
		return copySection(w, s.ra, off, end-off, buf)
	}
	if off == end {
		return nil
	}
	if s.r == nil {
		if err := s.open(context.Background(), env, false); err != nil {
			return err
		}
	}
	if off < s.pos {
		k := min(end, s.pos)
		i := sort.Search(len(s.saved), func(i int) bool { return s.saved[i].end > off }) // the plan put [off, k) in it
		if err := copySection(w, s.spool, s.spoolAt[i]+off-s.saved[i].start, k-off, buf); err != nil {
			return err
		}
		off = k
	}
	if off == end {
		return nil
	}
	if err := s.skip(off, buf); err != nil {
		return err
	}
	return s.read(w, end-off, buf)
}

// skip takes the stream to off, which is in one of runs. What it passes in them may be saved.
func (s *segInput) skip(off int64, buf []byte) error {
	for off >= s.runs[0].end {
		if len(s.saved) > s.next && s.saved[s.next].start < s.runs[0].end {
			if err := s.read(io.Discard, s.runs[0].end-s.pos, buf); err != nil {
				return err
			}
		}
		err := s.r.Close()
		s.r = nil
		if err != nil {
			return err
		}
		s.runs = s.runs[1:]
		if err := s.openRun(); err != nil {
			return err
		}
	}
	return s.read(io.Discard, off-s.pos, buf)
}

// read copies the next n bytes of the stream to w, keeping aside those saved.
func (s *segInput) read(w io.Writer, n int64, buf []byte) error {
	for n > 0 {
		p := buf[:min(n, int64(len(buf)))]
		if _, err := io.ReadFull(s.r, p); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
		start, end := s.pos, s.pos+int64(len(p))
		for s.next < len(s.saved) && s.saved[s.next].start < end {
			x := s.saved[s.next]
			if a, b := max(x.start, start), min(x.end, end); a < b {
				if _, err := s.spool.Write(p[a-start : b-start]); err != nil {
					return err
				}
			}
			if x.end > end {
				break
			}
			s.next++
		}
		if _, err := w.Write(p); err != nil {
			return err
		}
		s.pos, n = end, n-int64(len(p))
	}
	return nil
}

// release lets go of the input: its stream (a build left before its end is stopped), its
// scratch, and what ReaderAt opened or built.
func (s *segInput) release() error {
	if s.done {
		return nil
	}
	s.done = true
	var err error
	if s.r != nil {
		err = s.r.Close()
	}
	if s.spool != nil {
		if derr := s.spool.Discard(); err == nil {
			err = derr
		}
	}
	if ni, ok := s.in.(*nodeInput); ok {
		if cerr := ni.close(); err == nil {
			err = cerr
		}
	}
	return err
}

func copySection(w io.Writer, ra io.ReaderAt, off, n int64, buf []byte) error {
	k, err := io.CopyBuffer(w, io.NewSectionReader(ra, off, n), buf)
	if err == nil && k < n {
		err = io.ErrUnexpectedEOF
	}
	return err
}

var zeroes = make([]byte, 256<<10)

func writeZeroes(w io.Writer, n int64) error {
	for n > 0 {
		k := min(n, int64(len(zeroes)))
		if _, err := w.Write(zeroes[:k]); err != nil {
			return err
		}
		n -= k
	}
	return nil
}
