package reassemble

import (
	"cmp"
	"context"
	"fmt"
	"io"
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
	buf := make([]byte, 256<<10)
	ahead, cur := 0, -1 // firsts opened, and the latest of them begun
	for k, sg := range segs {
		if err := ctx.Err(); err != nil {
			return err
		}
		for cur+1 < len(firsts) && firsts[cur+1].seg <= k {
			cur++
		}
		for ; BuildAhead > 0 && ahead < len(firsts) && ahead <= cur+aheadInputs; ahead++ {
			if s := st[firsts[ahead].input]; s.r == nil && !s.done {
				if err := s.open(env, true); err != nil {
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

type span struct{ start, end int64 }

// segInput is how CopySegments reads one input.
type segInput struct {
	in     Input
	last   int  // index of the last segment reading it
	stream bool // read through Open; otherwise ReaderAt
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
			s = &segInput{in: inputs[sg.Input]}
			st[sg.Input] = s
		}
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

// open starts reading the stream, ahead of its first read if ahead.
func (s *segInput) open(env Env, ahead bool) error {
	r, err := s.in.Open()
	if err != nil {
		return err
	}
	if ahead {
		r = newAheadReader(r)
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
		if err := s.open(env, false); err != nil {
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
