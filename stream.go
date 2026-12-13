package reassemble

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"sort"
	"time"

	"github.com/W-Floyd/go-reassemble/internal/splicelayout"
)

const (
	// passBuffer is how much of the source a pass reads at once.
	passBuffer = 1 << 20
	// maxPending bounds the container bytes a streamer may read before reporting their span.
	maxPending = 64 << 20
	// maxScratch bounds the members a pass holds in scratch space until it ends, each maybe
	// an open file. Members past it are read again from the source after the pass.
	maxScratch = 1024
)

var spliceID = OpID{Name: "splice", Version: 1}

// ingestTop ingests the caller's object, which can be read in place, reading it once from
// start to end: streamed when the analyzer that would be tried first is a Streamer, and
// otherwise named, then analyzed as objects below it are.
func (a *Archive) ingestTop(ctx context.Context, sec *io.SectionReader, hint Hint, s *session) (Digests, *source, error) {
	size := sec.Size()
	br := bufio.NewReaderSize(sec, passBuffer)
	head, err := br.Peek(int(min(size, headSize)))
	if err != nil && err != io.EOF {
		return Digests{}, nil, err
	}
	src := &source{ReaderAt: sec, size: size}
	var d Digests
	if an, st, key := a.streamerFor(head, size, hint, s); st != nil {
		var ok bool
		if d, ok, err = a.stream(ctx, an, st, key, src, br, hint, s); err != nil {
			return Digests{}, nil, err
		}
		if ok {
			if a.keepBlobs {
				if d, err = a.adopt(src, d, true); err != nil {
					return d, nil, err
				}
			}
			if err := a.recordHead(src, d); err != nil {
				return d, nil, err
			}
			return d, src, a.record(s, hint, d.SHA256)
		}
	} else {
		dg, hd := NewDigester(), newHeadDigester()
		if _, err := io.CopyBuffer(io.MultiWriter(dg, hd), br, make([]byte, passBuffer)); err != nil {
			return Digests{}, nil, err
		}
		d, src.head = dg.Sum(), hd.Sum()
	}
	return a.ingestSource(ctx, src, d, true, hint, 0, s, nil)
}

// writerOnly hides a writer's ReadFrom, so that io.CopyBuffer uses the buffer it is given.
type writerOnly struct{ io.Writer }

// streamerFor returns the analyzer decompose would try first, if it is a Streamer and its
// recipe can be built.
func (a *Archive) streamerFor(head []byte, size int64, hint Hint, s *session) (Analyzer, Streamer, string) {
	if a.maxDepth <= 0 {
		return nil, nil, ""
	}
	if _, ok := a.reg.Op(spliceID); !ok {
		return nil, nil, ""
	}
	for i, an := range s.list {
		if an.Sniff(head, size, hint) {
			st, _ := an.(Streamer)
			return an, st, s.keys[i]
		}
	}
	return nil, nil, ""
}

// stream reads src once through st, and stores the splice it assembles from the spans,
// proven from them. It returns src's every digest, its head set, and whether it stored a
// recipe: if not, src is to be ingested as it would have been without streaming. Only
// errors that would fail that too are returned.
func (a *Archive) stream(ctx context.Context, an Analyzer, st Streamer, key string, src *source, br *bufio.Reader, hint Hint, s *session) (Digests, bool, error) {
	p := &pass{a: a, br: br, dg: NewDigester(), hd: newHeadDigester(), size: src.size, routing: true, mh: sha256.New()}
	defer p.discard()
	serr := st.Stream(ctx, p, src.size, p.span)
	if serr == nil {
		serr = p.complete()
	}
	if serr != nil {
		if err := ctx.Err(); err != nil {
			return Digests{}, false, err
		}
		p.routing = false
		if err := p.drain(); err != nil {
			return Digests{}, false, err
		}
	}
	if p.readErr != nil {
		return Digests{}, false, p.readErr
	}
	d := p.dg.Sum()
	src.head = p.hd.Sum()
	if d.Size != src.size {
		return Digests{}, false, fmt.Errorf("reassemble: read %d bytes of %d", d.Size, src.size)
	}
	if serr != nil {
		a.logf("%s %s: %s stream failed, analyzing in place: %v", d.SHA256, hint.Path, an.ID(), serr)
		return d, false, nil
	}
	// As decompose would find: nothing new to do, or this analyzer to be skipped.
	if ok, err := a.Exists(d.SHA256); err != nil || ok {
		return d, false, err
	}
	if tried, err := a.store.Tried(d.SHA256, hint.Kind); err != nil || slices.Contains(tried, key) {
		return d, false, err
	}
	rec, err := a.assemble(ctx, an, p, d, src, s)
	if err != nil {
		a.logf("%s %s: %s streamed, rejected: %v", d.SHA256, hint.Path, an.ID(), err)
		return d, false, nil
	}
	if _, err := a.store.PutRecipe(rec); err != nil {
		return d, false, err
	}
	a.logf("%s %s: %s, proven from one pass", d.SHA256, hint.Path, rec.Op)
	return d, true, nil
}

// pass is the reader a Streamer reads its object through. Every byte goes to the object's
// digesters; once a span covers it, a member's goes to its SHA-256 and, if the store has
// nothing with its head and size, to scratch space, and the container's own are kept.
type pass struct {
	a    *Archive
	br   *bufio.Reader
	dg   *Digester
	hd   *headDigester
	size int64

	routing bool
	readErr error
	end     int64  // reported spans reach here
	routed  int64  // bytes handed to their spans
	pending []byte // bytes read past routed, before their span was reported
	queue   []Span // reported, not yet all routed

	runs    []run // the container's own bytes, contiguous runs merged
	members []*passMember
	cur     *passMember
	mh      hash.Hash // cur's SHA-256
	mdg     *Digester // cur's every digest instead, if it is copied to scratch: it is new
	scratch int       // members held in scratch space
}

// run is container bytes the pass read at off.
type run struct {
	off int64
	b   []byte
}

type passMember struct {
	off, len int64
	entry    *Entry // the streamer's, which it may fill in until Stream returns
	h        Hash
	d        Digests // every digest, if taken as it was copied
	head     Hash
	headBuf  []byte   // its first bytes, until its head is known
	tmp      TempFile // its bytes, copied as they were read; nil if probably stored, or too many
	stored   bool
}

func (p *pass) Read(b []byte) (int, error) {
	n, err := p.br.Read(b)
	if n > 0 {
		p.dg.Write(b[:n])
		p.hd.Write(b[:n])
		if p.routing {
			if ferr := p.feed(b[:n]); ferr != nil {
				p.routing = false
				return n, ferr
			}
		}
	}
	if err != nil && err != io.EOF {
		p.readErr = err
	}
	return n, err
}

func (p *pass) span(s Span) error {
	if s.Off != p.end || s.Len <= 0 || s.Len > p.size-s.Off {
		return fmt.Errorf("reassemble: span [%d, +%d) does not follow %d in %d bytes", s.Off, s.Len, p.end, p.size)
	}
	p.end += s.Len
	p.queue = append(p.queue, s)
	return p.feed(nil)
}

// feed hands b, read after any pending bytes, to the spans reported for them.
func (p *pass) feed(b []byte) error {
	if len(p.pending) == 0 {
		n, err := p.route(b)
		if err == nil && n < len(b) {
			p.pending = append([]byte(nil), b[n:]...)
		}
		return err
	}
	p.pending = append(p.pending, b...)
	if len(p.pending) > maxPending {
		return fmt.Errorf("reassemble: over %d bytes read before their span", maxPending)
	}
	n, err := p.route(p.pending)
	if p.pending = p.pending[n:]; len(p.pending) == 0 {
		p.pending = nil
	}
	return err
}

// route hands the start of b to the spans reported for it, and returns how much.
func (p *pass) route(b []byte) (int, error) {
	n := 0
	for n < len(b) && len(p.queue) > 0 {
		s := p.queue[0]
		k := int(min(int64(len(b)-n), s.Off+s.Len-p.routed))
		if err := p.deliver(s, b[n:n+k]); err != nil {
			return n, err
		}
		p.routed += int64(k)
		n += k
		if p.routed == s.Off+s.Len {
			p.queue = p.queue[1:]
			if s.Member != nil {
				if err := p.finish(); err != nil {
					return n, err
				}
			}
		}
	}
	return n, nil
}

func (p *pass) deliver(s Span, b []byte) error {
	if s.Member == nil {
		if k := len(p.runs) - 1; k >= 0 && p.runs[k].off+int64(len(p.runs[k].b)) == p.routed {
			p.runs[k].b = append(p.runs[k].b, b...)
		} else {
			p.runs = append(p.runs, run{p.routed, append([]byte(nil), b...)})
		}
		return nil
	}
	if p.cur == nil {
		p.cur = &passMember{off: s.Off, len: s.Len, entry: s.Member, headBuf: make([]byte, 0, min(s.Len, headSize))}
		p.mh.Reset()
	}
	m := p.cur
	if m.headBuf != nil {
		k := min(len(b), cap(m.headBuf)-len(m.headBuf))
		m.headBuf = append(m.headBuf, b[:k]...)
		if b = b[k:]; len(m.headBuf) < cap(m.headBuf) {
			return nil
		}
		if err := p.decide(m); err != nil {
			return err
		}
	}
	if len(b) == 0 {
		return nil
	}
	if m.tmp == nil {
		p.mh.Write(b)
		return nil
	}
	p.mdg.Write(b)
	_, err := m.tmp.Write(b)
	return err
}

// decide, once m's head has been read, copies m to scratch space if nothing stored has its
// head and size: it is certainly new, and every digest is taken, which a new object needs
// and would otherwise read its copy again for. Otherwise m is probably stored, and only its
// SHA-256 is taken.
func (p *pass) decide(m *passMember) error {
	m.head = sha256.Sum256(m.headBuf)
	hs, err := p.a.store.Heads(m.head, m.len)
	if err != nil {
		return err
	}
	if len(hs) == 0 && p.scratch < maxScratch {
		if m.tmp, err = p.a.store.CreateTemp(); err != nil {
			return err
		}
		p.scratch++
		p.mdg = NewDigester()
		p.mdg.Write(m.headBuf)
		if _, err := m.tmp.Write(m.headBuf); err != nil {
			return err
		}
	} else {
		p.mh.Write(m.headBuf)
	}
	m.headBuf = nil
	return nil
}

// finish names the member just read, and drops its copy if it is stored already.
func (p *pass) finish() error {
	m := p.cur
	p.cur = nil
	p.members = append(p.members, m)
	if p.mdg != nil {
		m.d, p.mdg = p.mdg.Sum(), nil
		m.h = m.d.SHA256
	} else {
		p.mh.Sum(m.h[:0])
	}
	ok, err := p.a.Exists(m.h)
	if err != nil {
		return err
	}
	if ok && m.tmp != nil {
		m.tmp.Discard()
		m.tmp = nil
		p.scratch--
	}
	m.stored = ok
	return nil
}

// complete reads what the streamer left unread, and checks its spans covered every byte.
func (p *pass) complete() error {
	if err := p.drain(); err != nil {
		return err
	}
	if p.end != p.size || p.routed != p.size {
		return fmt.Errorf("reassemble: spans cover %d bytes of %d", p.end, p.size)
	}
	return nil
}

func (p *pass) drain() error {
	_, err := io.CopyBuffer(writerOnly{io.Discard}, p, make([]byte, passBuffer))
	return err
}

// discard frees the scratch copies not handed on.
func (p *pass) discard() {
	for _, m := range append(p.members, p.cur) {
		if m != nil && m.tmp != nil {
			m.tmp.Discard()
			m.tmp = nil
		}
	}
}

// assemble ingests the members a pass found, and returns the splice of them and the
// container's own bytes, proven from the pass: built too, if WithRebuildAll. Members
// are ingested as Emitter.ChildAsync would, from their scratch copies; one whose head
// matched but that was not stored after all is read again from src first.
func (a *Archive) assemble(ctx context.Context, an Analyzer, p *pass, d Digests, src *source, s *session) (*Recipe, error) {
	if len(p.members) == 0 {
		return nil, errors.New("no members")
	}
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	em := &emitter{a: a, ctx: actx, depth: 1, s: s, anc: &ancestors{h: d.SHA256}, noHold: !a.rebuildAll}
	defer em.release()
	waits := make([]func() (InputSpec, error), 0, len(p.members))
	var err error
	for _, m := range p.members {
		hint := Hint{Path: m.entry.Path, Kind: m.entry.Kind}
		if m.stored {
			err := a.record(s, hint, m.h)
			in := RefTo(m.h, m.len)
			waits = append(waits, func() (InputSpec, error) { return in, err })
			continue
		}
		if m.tmp == nil {
			if m.tmp, err = a.reread(src, m); err != nil {
				break
			}
		}
		msrc := &source{ReaderAt: m.tmp, size: m.len, tmp: m.tmp, head: m.head}
		m.tmp = nil
		md := m.d // every digest, taken as m was copied
		waits = append(waits, em.async(func() (InputSpec, error) {
			d, kept, err := a.ingestSource(actx, msrc, md, true, hint, em.depth, s, em.anc)
			return em.settle(d, kept, err)
		}))
	}
	if err != nil {
		cancel()
	}
	ins := make([]spanInput, len(waits))
	for i, w := range waits {
		in, werr := w()
		if werr != nil && err == nil {
			err = werr
			cancel()
		}
		m := p.members[i]
		ins[i] = spanInput{m.off, m.len, in, *m.entry}
	}
	if err != nil {
		return nil, err
	}

	segs, residue, inputs, entries := layoutSplice(p.runs, ins)
	if len(residue) > 0 {
		var in InputSpec
		if len(residue) <= MaxInline {
			in, err = em.Data(residue)
		} else {
			in, err = em.Raw(bytes.NewReader(residue))
		}
		if err != nil {
			return nil, err
		}
		inputs = append([]InputSpec{in}, inputs...)
	}
	params, err := json.Marshal(spliceParams{segs})
	if err != nil {
		return nil, err
	}
	if params, err = Canonical(params); err != nil {
		return nil, err
	}
	rec := &Recipe{
		Schema: SchemaVersion,
		Target: TargetOf(d),
		Op:     spliceID.String(),
		Params: params,
		Inputs: inputs,
		Meta:   &Meta{Analyzer: an.ID().String(), Tool: a.tool, Created: a.now().UTC().Format(time.RFC3339), Entries: entries},
	}
	if err := rec.Validate(); err != nil {
		return nil, err
	}
	members := make([]spanHash, len(p.members))
	for i, m := range p.members {
		members[i] = spanHash{m.off, m.len, m.h}
	}
	if err := proveSplice(rec, d, p.runs, members, residue); err != nil {
		return nil, err
	}
	if a.rebuildAll {
		got, err := a.buildRecipe(ctx, rec, io.Discard, false)
		if err != nil {
			return nil, err
		}
		if got.SHA256 != d.SHA256 || got.Size != d.Size {
			return nil, fmt.Errorf("built %s (%d bytes), not the original", got.SHA256, got.Size)
		}
	}
	return rec, nil
}

// reread copies member m from src to scratch space, checking it is what the pass hashed.
func (a *Archive) reread(src *source, m *passMember) (TempFile, error) {
	f, err := a.store.CreateTemp()
	if err != nil {
		return nil, err
	}
	dg := NewDigester()
	_, err = io.CopyBuffer(io.MultiWriter(f, dg), io.NewSectionReader(src, m.off, m.len), make([]byte, min(m.len, passBuffer)+1))
	if err == nil {
		if m.d = dg.Sum(); m.d.SHA256 != m.h {
			err = fmt.Errorf("reassemble: %s changed during ingest", m.entry.Path)
		}
	}
	if err != nil {
		f.Discard()
		return nil, err
	}
	return f, nil
}

type spliceParams struct {
	Segments [][3]int64 `json:"segments"`
}

// spanInput is a member span and the input it was stored as.
type spanInput struct {
	off, len int64
	in       InputSpec
	entry    Entry
}

// layoutSplice lays out a streamed container as splice.Builder does for its analyzer: each
// run of the container's own bytes a literal, each member all of its input, the same input
// once. The residue, if any, is to be input 0, before inputs; entries are numbered so.
func layoutSplice(runs []run, members []spanInput) (segs [][3]int64, residue []byte, inputs []InputSpec, entries []Entry) {
	var l splicelayout.Layout
	r := 0
	literal := func(end int64) {
		for ; r < len(runs) && runs[r].off < end; r++ {
			l.Literal(runs[r].b)
		}
	}
	for _, m := range members {
		literal(m.off)
		i := slices.IndexFunc(inputs, func(x InputSpec) bool { return x.Ref != nil && m.in.Ref != nil && *x.Ref == *m.in.Ref })
		if i < 0 {
			i = len(inputs)
			inputs = append(inputs, m.in)
		}
		l.Add([3]int64{int64(i), 0, m.len})
		e := m.entry
		e.Input = i
		entries = append(entries, e)
	}
	literal(1<<63 - 1)
	residue = l.Residue.Bytes()
	if len(residue) > 0 {
		for i := range entries {
			entries[i].Input++
		}
	}
	return l.Final(), residue, inputs, entries
}

// spanHash is a member span and the SHA-256 of the bytes the pass read there.
type spanHash struct {
	off, len int64
	h        Hash
}

// proveSplice checks, with no I/O, that rec builds the container a pass read as d, whose
// own bytes were runs and whose members were members: the spans tile the container, the
// segments tile the target, each member segment is all of an input with the SHA-256 the
// pass took of exactly that span, and every other segment is zeros or residue (an inline
// input, or residue's object) equal to the bytes the pass kept there.
func proveSplice(rec *Recipe, d Digests, runs []run, members []spanHash, residue []byte) error {
	if rec.Op != spliceID.String() {
		return fmt.Errorf("op %s is not %s", rec.Op, spliceID)
	}
	if rec.Target != TargetOf(d) {
		return errors.New("target is not the object the pass read")
	}
	var params spliceParams
	if err := json.Unmarshal(rec.Params, &params); err != nil {
		return err
	}

	type piece struct {
		off, len int64
		b        []byte // the container's own; nil for a member
		h        Hash
	}
	var pieces []piece
	for _, r := range runs {
		pieces = append(pieces, piece{off: r.off, len: int64(len(r.b)), b: r.b})
	}
	for _, m := range members {
		pieces = append(pieces, piece{off: m.off, len: m.len, h: m.h})
	}
	slices.SortStableFunc(pieces, func(x, y piece) int { return cmp.Compare(x.off, y.off) })
	var end int64
	for _, pc := range pieces {
		if pc.off != end || pc.len <= 0 {
			return fmt.Errorf("spans: [%d, +%d) does not follow %d", pc.off, pc.len, end)
		}
		end += pc.len
	}
	if end != d.Size {
		return fmt.Errorf("spans cover %d bytes of %d", end, d.Size)
	}
	at := func(o int64) int {
		return sort.Search(len(pieces), func(i int) bool { return pieces[i].off+pieces[i].len > o })
	}
	// own is the container's own bytes at [o, o+n), if the pass kept them all.
	own := func(o, n int64) ([]byte, bool) {
		var out []byte
		for i := at(o); n > 0; i++ {
			if i >= len(pieces) || pieces[i].b == nil {
				return nil, false
			}
			pc := pieces[i]
			k := min(n, pc.off+pc.len-o)
			out = append(out, pc.b[o-pc.off:o-pc.off+k]...)
			o, n = o+k, n-k
		}
		return out, true
	}
	resRef := Ref{sha256.Sum256(residue), int64(len(residue))}

	var o int64
	for i, sg := range params.Segments {
		in, off, n := sg[0], sg[1], sg[2]
		if n <= 0 || n > d.Size-o {
			return fmt.Errorf("segment %d: length %d at %d of %d", i, n, o, d.Size)
		}
		ok := false
		switch {
		case in == splicelayout.Zeros:
			b, kept := own(o, n)
			ok = kept && off == 0 && !slices.ContainsFunc(b, func(c byte) bool { return c != 0 })
		case in >= 0 && in < int64(len(rec.Inputs)):
			spec := rec.Inputs[in]
			data := spec.Data
			if spec.Ref != nil && *spec.Ref == resRef {
				data = residue
			}
			if data != nil && off >= 0 && off <= int64(len(data))-n {
				b, kept := own(o, n)
				ok = kept && bytes.Equal(b, data[off:off+n])
			}
			if !ok && spec.Ref != nil && off == 0 && spec.Ref.Size == n {
				pc := pieces[at(o)]
				ok = pc.b == nil && pc.off == o && pc.len == n && pc.h == spec.Ref.SHA256
			}
		}
		if !ok {
			return fmt.Errorf("segment %d %v at %d is not the bytes read there", i, sg, o)
		}
		o += n
	}
	if o != d.Size {
		return fmt.Errorf("segments total %d bytes, target is %d", o, d.Size)
	}
	return nil
}
