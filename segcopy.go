package reassemble

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"math"
	"slices"
	"sort"
)

// maxStreams is how many inputs built on demand CopySegments streams at once. Each open
// stream is a build paused mid-way, holding what its op holds (a preflate frame is up to
// 64 MiB); an input first wanted while all are open is built to scratch space instead.
const maxStreams = 64

// CopySegments writes segs, in order, from inputs: what a Layout op builds. An input built
// on demand is read once from its start, as a stream; bytes of it that a later segment wants
// after the stream has passed them are kept aside in env's scratch space as they pass. Each
// input is let go after its last segment, so its stream, scratch and open blob do not
// outlive their use.
func CopySegments(ctx context.Context, env Env, inputs []Input, segs []Segment, w io.Writer) (err error) {
	st, firsts := planSegments(inputs, segs)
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
			}
		}
		if sg.Input < 0 {
			if err := writeZeroes(w, sg.Len); err != nil {
				return err
			}
			continue
		}
		s := st[sg.Input]
		if err := s.copy(env, w, sg.Off, sg.Off+sg.Len, buf); err != nil {
			return fmt.Errorf("input %d [%d, +%d): %w", sg.Input, sg.Off, sg.Len, err)
		}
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
	ahead := 0
	for k := range pieces {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := &pieces[k]
		if p.input < 0 {
			if err := writeZeroes(w, p.n); err != nil {
				return err
			}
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
	}
	return nil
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
	last   int  // index of the last segment reading it
	stream bool // read through Open; otherwise ReaderAt
	want   span // all that is read of it
	// saved is what of the stream is read again once passed: sorted, disjoint, and each
	// later read lies within one span.
	saved []span

	r       io.ReadCloser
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
func planSegments(inputs []Input, segs []Segment) ([]*segInput, []first) {
	st := make([]*segInput, len(inputs))
	for k, sg := range segs {
		if sg.Input < 0 {
			continue
		}
		s := st[sg.Input]
		if s == nil {
			s = &segInput{in: inputs[sg.Input], want: span{sg.Off, sg.Off}}
			st[sg.Input] = s
		}
		s.want = span{min(s.want.start, sg.Off), max(s.want.end, sg.Off+sg.Len)}
		s.last = k
	}
	open := 0
	seen := make([]bool, len(inputs))
	var firsts []first
	for k, sg := range segs {
		if sg.Input < 0 || st[sg.Input].in.Stored() {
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
		if len(s.saved) == 0 {
			continue
		}
		slices.SortFunc(s.saved, func(a, b span) int { return cmp.Compare(a.start, b.start) })
		out := s.saved[:1]
		for _, x := range s.saved[1:] {
			if l := &out[len(out)-1]; x.start <= l.end {
				l.end = max(l.end, x.end)
			} else {
				out = append(out, x)
			}
		}
		s.saved = out
		s.spoolAt = make([]int64, len(out))
		var at int64
		for i, x := range out {
			s.spoolAt[i] = at
			at += x.end - x.start
		}
	}
	return st, firsts
}

// part is whether to build only the range wanted of the stream: each of a tar's members cut
// from what a gzip of it inflates to would otherwise inflate all before it. Most of an input
// is read whole, which ops build on more cores than a range.
func (s *segInput) part() bool {
	ni, ok := s.in.(*nodeInput)
	if !ok || innerChecks(ni.ctx) {
		return false
	}
	if sequential(ni.ctx) != nil { // whose long ranges use every core too
		if s.want.start == 0 {
			return false
		}
	} else if 2*(s.want.end-s.want.start) > ni.Size() {
		return false
	}
	n, err := ni.node()
	if err != nil {
		return false
	}
	_, ok = n.op.(Ranged)
	return ok
}

// open starts reading the stream, ahead of its first read if ahead.
func (s *segInput) open(ctx context.Context, env Env, ahead bool) error {
	n := s.in.Size()
	var r io.ReadCloser
	var err error
	if s.part() {
		n = s.want.end - s.want.start
		r, err = s.in.OpenRange(s.want.start, n)
		s.pos = s.want.start
	} else {
		r, err = s.in.Open()
	}
	if err != nil {
		return err
	}
	if ahead {
		r = newAheadReader(ctx, r, n)
	}
	s.r = r
	if len(s.saved) > 0 {
		if s.spool, err = env.CreateTemp(); err != nil {
			return err
		}
	}
	return nil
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
	if err := s.read(io.Discard, off-s.pos, buf); err != nil {
		return err
	}
	return s.read(w, end-off, buf)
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
