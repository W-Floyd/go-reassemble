package reassemble

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime/pprof"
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

// ingestOnce ingests r, reading it once from start to end: in place if it can be read at
// offsets, and otherwise copied to scratch space as it is read. It is streamed when the
// analyzer that would be tried first is a Streamer, and otherwise named, then analyzed.
func (a *Archive) ingestOnce(ctx context.Context, r io.Reader, hint Hint, depth int, s *session, anc *ancestors) (_ Digests, kept *source, err error) {
	var src *source
	sec, inplace := inPlace(r)
	var t *Task
	if depth > 0 { // the top object's task is its ingest's
		var size int64
		if inplace {
			size = sec.Size()
			partialOf(ctx).sized(size)
		}
		ctx, t = a.withTask(ctx, "object", hint.Path, size)
		defer t.End()
		// Its progress is how far it has been read: in place, contiguously from the start
		// (its hash pass); streamed, in all.
		if inplace {
			sec = io.NewSectionReader(ReportReads(ctx, sec, size), 0, size)
		} else {
			r = &taskReader{r: r, t: t}
		}
	}
	if inplace {
		src, r = &source{ReaderAt: sec, size: sec.Size()}, sec
	} else {
		f, err := a.store.CreateBlobTemp()
		if err != nil {
			return Digests{}, nil, err
		}
		// Its size is known once r ends; nothing reads f until then.
		src, r = &source{ReaderAt: f, size: -1, tmp: f}, io.TeeReader(r, f)
	}
	owned := true
	defer func() {
		if owned && kept == nil {
			src.Discard()
		}
	}()
	if depth == 0 {
		s.top.arm() // before the first read: a pass counts from its first byte
	}
	br := bufio.NewReaderSize(r, passBuffer)
	head, err := br.Peek(headSize + 1)
	if err != nil && err != io.EOF {
		return Digests{}, nil, err
	}
	if src.size < 0 && len(head) <= headSize {
		src.size = int64(len(head))
	}
	head = head[:min(len(head), headSize)]
	sniff := src.size
	if sniff < 0 {
		sniff = headSize + 1
	}
	var d Digests
	if an, st, key := a.streamerFor(head, sniff, hint, depth, s); st != nil && (anc == nil || !anc.span) {
		var ok bool
		if d, ok, err = a.stream(ctx, an, st, key, src, br, slices.Clone(head), hint, depth, s, anc); err != nil {
			return Digests{}, nil, err
		}
		if ok {
			return a.streamed(ctx, src, d, hint, depth, s, anc)
		}
	} else if depth == 0 && s.topRaw != nil && !hint.Data {
		hd := a.newHeadDigester()
		hd.Write(head)
		src.head = hd.Sum()
		if hs, err := a.store.Heads(src.head, src.size); err != nil {
			return Digests{}, nil, err
		} else if len(hs) == 0 { // new, probably: hashed as decomposition reads it
			owned = false
			pd := a.hashPending(ctx, s.topRaw, src.size, hint.Path, s.top)
			return a.ingestPending(ctx, src, pd, hint, s, anc)
		}
		if d, err = a.hashPass(br, src); err != nil {
			return Digests{}, nil, err
		}
		s.top.arm()
	} else {
		if d, err = a.hashPass(br, src); err != nil {
			return Digests{}, nil, err
		}
		if depth == 0 { // named: decomposing starts
			s.top.arm()
		}
	}
	owned = false
	t.Set(src.size, src.size) // read through: a spooled one's size is known now, so its work weighs it
	return a.ingestSource(ctx, src, d, hint, depth, s, anc)
}

// hashPass reads src through br to its end for its digests and head.
func (a *Archive) hashPass(br io.Reader, src *source) (Digests, error) {
	dg, hd := a.newDigester(src.size), a.newHeadDigester()
	if _, err := io.CopyBuffer(io.MultiWriter(dg, hd), br, make([]byte, passBuffer)); err != nil {
		return Digests{}, err
	}
	d := dg.Sum()
	src.head = hd.Sum()
	if src.size < 0 {
		src.size = d.Size
	}
	return d, nil
}

// streamed records src, stored by a recipe from one pass as d, as ingestSource records an
// object it decomposed, and returns it as ingest does.
func (a *Archive) streamed(ctx context.Context, src *source, d Digests, hint Hint, depth int, s *session, anc *ancestors) (Digests, *source, error) {
	keep := a.keepBlobs
	if !keep {
		ok, err := s.builds(ctx, a, d.ID)
		if err != nil {
			return d, nil, err
		}
		if keep = !ok; keep {
			a.logf("%s %s: decomposed, but keeping its bytes: it does not build without them", d.ID, hint.Path)
		}
	}
	if keep {
		if err := a.adopt(src, d); err != nil {
			return d, nil, err
		}
	}
	if err := a.recordHead(src, d); err != nil {
		return d, nil, err
	}
	if hint.Synthetic {
		if err := a.markSynthetic(d.ID); err != nil {
			return d, nil, err
		}
	} else if depth > 0 && s.idle != nil { // Ingest takes the top object's last
		if keep {
			s.idle.add(d, nil, nil)
		} else {
			known, pin := a.lasting(src, anc)
			s.idle.add(d, known, pin)
		}
	}
	if keep && src.tmp != nil {
		return d, nil, a.record(s, hint, d.ID) // adopted: no longer to be read
	}
	return d, src, a.record(s, hint, d.ID)
}

// writerOnly hides a writer's ReadFrom, so that io.CopyBuffer uses the buffer it is given.
type writerOnly struct{ io.Writer }

// streamerFor returns the analyzer decompose would try first on an object at depth, if it
// is a Streamer and its recipe can be built.
func (a *Archive) streamerFor(head []byte, size int64, hint Hint, depth int, s *session) (Analyzer, Streamer, string) {
	if depth >= a.maxDepth || hint.Data {
		return nil, nil, ""
	}
	if _, ok := a.reg.Op(spliceID); !ok {
		return nil, nil, ""
	}
	for i, an := range s.list {
		if an.Sniff(head, size, hint) {
			st, _ := an.(Streamer)
			return an, st, s.key(i, hint.Kind)
		}
	}
	return nil, nil, ""
}

// stream reads src once through st, and stores the splice it assembles from the spans,
// proven from them. Members are ingested as they are read, unless their entries come at the
// end: before src is named, so for a container already stored this is wasted, but cheaply,
// its members found stored as they pass. It returns src's digests, its head set, and whether
// it stored a recipe: if not, src is to be ingested as it would have been without
// streaming. Only errors that would fail that too are returned.
//
// src's size may be unknown (-1) until the pass ends, as it is when it is being copied to
// scratch space: st was picked from head and a lower bound, and the pick is checked then.
func (a *Archive) stream(ctx context.Context, an Analyzer, st Streamer, key string, src *source, br *bufio.Reader, head []byte, hint Hint, depth int, s *session, anc *ancestors) (Digests, bool, error) {
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	actx, at := a.withTask(actx, "analyze", an.ID().String(), max(src.size, 0)) // members under it, as on the other path
	defer at.End()
	// Its hash is unknown until the pass ends; a member, shorter, cannot be it.
	em := &emitter{a: a, ctx: actx, depth: depth + 1, s: s, anc: &ancestors{up: anc, src: src}, noHold: !a.rebuildAll}
	defer em.release() // before cancel: members ingested meanwhile are as good on any path
	sized := src.size >= 0
	p := &pass{a: a, br: br, dg: a.newDigester(src.size), hd: a.newHeadDigester(), size: src.size, routing: true, em: em, cancel: cancel, group: NewGroup()}
	if src.size < 0 || src.size >= a.shownMin() {
		p.chunks = newChunkMap()
		at.setChunks(p.chunks)
		if f, ok := an.(Foreteller); ok && sized {
			if ends, err := f.Foretell(src, src.size); err == nil { // else Stream says why, if it matters
				p.chunks.foretell(ends)
			}
		}
	}
	defer p.discard()
	var serr error
	pprof.Do(ctx, pprof.Labels("analyzer", an.ID().String()), func(ctx context.Context) { serr = st.Stream(ctx, p, src.size, p.span) })
	if serr == nil {
		serr = p.complete()
	}
	if serr != nil {
		if err := ctx.Err(); err != nil {
			return Digests{}, false, err
		}
		p.routing = false
		at.setChunks(nil) // it goes no further, but the reading does
		if err := p.drain(); err != nil {
			return Digests{}, false, err
		}
	}
	if p.readErr != nil {
		return Digests{}, false, p.readErr
	}
	d := p.dg.Sum()
	src.head = p.hd.Sum()
	if !sized {
		src.size = d.Size
	} else if d.Size != src.size {
		return Digests{}, false, fmt.Errorf("reassemble: read %d bytes of %d", d.Size, src.size)
	}
	if serr != nil {
		a.logf("%s %s: %s stream failed, analyzing in place: %v", d.ID, hint.Path, an.ID(), serr)
		if ok, err := a.Exists(d.ID); err != nil {
			return d, false, err
		} else if ok && p.chunks != nil {
			m := newChunkMap()
			m.set(m.add(d.Size), ChunkReused)
			at.setChunks(m)
		}
		return d, false, nil
	}
	// As decompose would find: nothing new to do, or this analyzer to be skipped.
	if ok, err := a.Exists(d.ID); err != nil || ok || anc.has(d) {
		return d, false, err
	}
	if tried, err := a.store.Tried(d.ID, hint.Kind); err != nil || slices.Contains(tried, key) {
		return d, false, err
	}
	if !sized {
		if _, _, k := a.streamerFor(head, d.Size, hint, depth, s); k != key {
			a.logf("%s %s: %s streamed, but not the analyzer for %d bytes", d.ID, hint.Path, an.ID(), d.Size)
			return d, false, nil
		}
	}
	rec, err := a.assemble(ctx, an, p, d, src)
	if err != nil {
		a.logf("%s %s: %s streamed, rejected: %v", d.ID, hint.Path, an.ID(), err)
		a.observe(Rejected{Analyzer: an.ID().String(), ID: d.ID, Path: hint.Path, Err: err, Retry: notVerdict(err)})
		return d, false, nil
	}
	if err := s.unchanged(); err != nil {
		return d, false, err
	}
	if _, err := a.putRecipe(rec); err != nil {
		return d, false, err
	}
	a.logf("%s %s: %s, proven from one pass", d.ID, hint.Path, rec.Op)
	a.observe(Stored{ID: d.ID, Size: d.Size, Path: hint.Path, Recipe: rec.Op})
	of := &ancestors{h: d.ID, size: d.Size, up: anc, src: src}
	if err := a.joinSpans(ctx, rec, depth+1, s, of); err != nil {
		return d, true, err
	}
	if v, ok := an.(Viewer); ok {
		em := &emitter{a: a, depth: depth + 1, s: s, anc: of, noHold: true}
		defer em.release()
		if err := a.views(ctx, an, v, &fileObject{src: src, d: d, hint: hint}, em, rec, viewsWhole); err != nil {
			return d, true, err
		}
	}
	return d, true, nil
}

// pass is the reader a Streamer reads its object through. Every byte goes to the object's
// digesters; once a span covers it, a member's goes to its identity hash and, if the store
// has nothing with its head and size, to scratch space, and the container's own are kept.
// A new member whose span is Final is ingested from its copy once it is read.
type pass struct {
	a      *Archive
	br     *bufio.Reader
	dg     *Digester
	hd     *headDigester
	size   int64 // -1 until r ends
	read   int64
	em     *emitter // members' parent
	cancel func()   // em's children's context
	group  string   // the members' Hint.Group

	routing bool
	readErr error
	end     int64  // reported spans reach here
	routed  int64  // bytes handed to their spans
	pending []byte // bytes read past routed, before their span was reported
	queue   []Span // reported, not yet all routed

	runs    []run // the container's own bytes, contiguous runs merged
	members []*passMember
	files   []passFile     // the member spans, in the order reported
	fileOf  map[*Entry]int // files' members, for links to them
	spanned int            // of files, those with bytes: members once routed
	cur     *passMember
	mh      *Digester // cur's
	scratch int       // members held in scratch space

	chunks *chunkMap // the spans; nil if too small to show
	at     int       // of them, the one being routed
}

// run is container bytes the pass read at off.
type run struct {
	off int64
	b   []byte
}

// passFile is a member span's entry, and which of members holds its bytes, -1 for none.
type passFile struct {
	entry  *Entry
	member int
}

type passMember struct {
	off, len int64
	entry    *Entry // the streamer's, which it may fill in until Stream returns
	h        Hash
	head     Hash
	headBuf  []byte   // its first bytes, until its head is known
	tmp      TempFile // its bytes, copied as they were read; nil if probably stored, or too many
	stored   bool
	final    bool                      // its span's
	chunk    int                       // of pass.chunks
	wait     func() (InputSpec, error) // ingesting it from tmp, once read
}

func (p *pass) Read(b []byte) (int, error) {
	n, err := p.br.Read(b)
	if n > 0 {
		p.read += int64(n)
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
	if s.Member != nil && s.Len == 0 {
		m := -1
		if s.Link != nil {
			i, ok := p.fileOf[s.Link]
			if !ok {
				return fmt.Errorf("reassemble: %s links to no member reported", s.Member.Path)
			}
			m = i
		}
		p.list(s.Member, m)
		return nil
	}
	if s.Off != p.end || s.Len <= 0 || p.size >= 0 && s.Len > p.size-s.Off {
		return fmt.Errorf("reassemble: span [%d, +%d) does not follow %d in %d bytes", s.Off, s.Len, p.end, p.size)
	}
	p.end += s.Len
	if s.Member != nil {
		p.list(s.Member, p.spanned)
		p.spanned++
	}
	p.queue = append(p.queue, s)
	p.chunks.add(s.Len)
	return p.feed(nil)
}

func (p *pass) list(e *Entry, member int) {
	p.files = append(p.files, passFile{e, member})
	if p.fileOf == nil {
		p.fileOf = map[*Entry]int{}
	}
	p.fileOf[e] = member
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
		if p.routed == s.Off {
			p.chunks.set(p.at, ChunkActive)
		}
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
			} else {
				p.chunks.set(p.at, ChunkDone)
			}
			p.at++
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
		p.cur = &passMember{off: s.Off, len: s.Len, entry: s.Member, final: s.Final, headBuf: make([]byte, 0, min(s.Len, headSize))}
		p.mh = p.a.newDigester(-1)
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
	p.mh.Write(b)
	if m.tmp == nil {
		return nil
	}
	_, err := m.tmp.Write(b)
	return err
}

// decide, once m's head has been read, copies m to scratch space if nothing stored has its
// head and size: it is certainly new. Otherwise m is probably stored, and only hashed.
func (p *pass) decide(m *passMember) error {
	m.head = p.a.id.Sum(m.headBuf)
	hs, err := p.a.store.Heads(m.head, m.len)
	if err != nil {
		return err
	}
	if len(hs) == 0 && p.scratch < maxScratch {
		if m.tmp, err = p.a.store.CreateBlobTemp(); err != nil {
			return err
		}
		p.scratch++
		if _, err := m.tmp.Write(m.headBuf); err != nil {
			return err
		}
	}
	p.mh.Write(m.headBuf)
	m.headBuf = nil
	return nil
}

// finish names the member just read, and drops its copy if it is stored already.
func (p *pass) finish() error {
	m := p.cur
	p.cur, m.chunk = nil, p.at
	p.members = append(p.members, m)
	m.h = p.mh.Sum().ID
	ok, err := p.em.stored(placeIn(p.em.ctx, m.off, m.len), m.h)
	if err != nil {
		return err
	}
	if ok && m.tmp != nil {
		m.tmp.Discard()
		m.tmp = nil
		p.scratch--
	}
	m.stored = ok
	if ok {
		p.chunks.set(m.chunk, ChunkReused)
		_, end := partialChild(p.em.ctx, m.entry.Path, m.len)
		end(Digests{m.h, m.len}, nil)
	} else {
		p.chunks.requeue(m.chunk) // until ingest gets to it
	}
	if !ok && m.final && m.tmp != nil {
		p.scratch--
		p.ingest(m)
	}
	return nil
}

// ingest ingests new member m from its copy, as Emitter.ChildAsync would.
func (p *pass) ingest(m *passMember) {
	em := p.em
	hint := Hint{Path: m.entry.Path, Kind: m.entry.Kind, Synthetic: m.entry.Kind != "", Group: p.group}
	msrc := &source{ReaderAt: m.tmp, size: m.len, tmp: m.tmp, head: m.head}
	m.tmp = nil
	md := Digests{m.h, m.len}
	m.wait = em.async(func() (InputSpec, error) {
		p.chunks.set(m.chunk, ChunkActive)
		ctx, t := p.a.withTask(placeIn(em.ctx, m.off, m.len), "object", hint.Path, m.len) // as ingestOnce's
		defer t.End()
		msrc.ReaderAt = ReportReads(ctx, msrc.ReaderAt, m.len)
		ctx, end := partialChild(ctx, hint.Path, m.len)
		d, kept, err := p.a.ingestSource(ctx, msrc, md, hint, em.depth, em.s, em.anc)
		end(d, err)
		if err == nil {
			p.chunks.set(m.chunk, ChunkDone)
		}
		return em.settle(d, kept, err)
	})
}

// complete reads what the streamer left unread, and checks its spans covered every byte.
func (p *pass) complete() error {
	if err := p.drain(); err != nil {
		return err
	}
	size := p.size
	if size < 0 {
		size = p.read
	}
	if p.end != size || p.routed != size {
		return fmt.Errorf("reassemble: spans cover %d bytes of %d", p.end, size)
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

// assemble ingests the members a pass found that it has not, and returns the splice of
// them and the container's own bytes, proven from the pass: built too, if WithRebuildAll.
// Members are ingested as Emitter.ChildAsync would, from their scratch copies; one whose
// head matched but that was not stored after all is read again from src first.
func (a *Archive) assemble(ctx context.Context, an Analyzer, p *pass, d Digests, src *source) (*Recipe, error) {
	if len(p.files) == 0 {
		return nil, errors.New("no members")
	}
	em, s, cancel := p.em, p.em.s, p.cancel
	waits := make([]func() (InputSpec, error), 0, len(p.members))
	var err error
	for _, m := range p.members {
		hint := Hint{Path: m.entry.Path, Kind: m.entry.Kind, Synthetic: m.entry.Kind != "", Group: p.group}
		if m.h == d.ID {
			err = errors.New("a member is the whole object")
			break
		}
		if m.wait != nil {
			waits = append(waits, m.wait)
			continue
		}
		if m.stored {
			err := a.recordStored(s, hint, Digests{m.h, m.len}, em.depth, em.anc)
			in := RefTo(m.h, m.len)
			waits = append(waits, func() (InputSpec, error) { return in, err })
			continue
		}
		if m.tmp == nil {
			if m.tmp, err = a.reread(src, m); err != nil {
				break
			}
		}
		p.ingest(m)
		waits = append(waits, m.wait)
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
		ins[i] = spanInput{m.off, m.len, in}
	}
	if err != nil {
		return nil, err
	}

	segs, residue, inputs, inputOf := layoutSplice(p.runs, ins)
	if len(inputs) == 0 && len(residue) > MaxInline {
		// Maybe the whole object, which cannot be its own input.
		inputs = []InputSpec{{Data: residue[:MaxInline]}}
		segs = splicelayout.CutResidue(segs, MaxInline)
		residue = residue[MaxInline:]
		in, err := em.Raw(bytes.NewReader(residue))
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, in)
	} else if len(residue) > 0 {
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
	var entries []Entry
	var empty []EmptyFile
	for _, f := range p.files {
		if f.member < 0 {
			empty = append(empty, EmptyFile{f.entry.Path, f.entry.Mode})
			continue
		}
		e := *f.entry
		e.Input = inputOf[f.member]
		entries = append(entries, e)
	}
	if err := em.empties(empty); err != nil {
		return nil, err
	}
	rec := &Recipe{
		Schema: SchemaVersion,
		Target: TargetOf(d),
		Op:     spliceID.String(),
		Params: params,
		Inputs: inputs,
		Meta:   &Meta{Analyzer: an.ID().String(), Tool: a.tool, Created: a.now().UTC().Format(time.RFC3339), Entries: entries, Empty: empty},
	}
	if err := rec.Validate(); err != nil {
		return nil, err
	}
	members := make([]spanHash, len(p.members))
	for i, m := range p.members {
		members[i] = spanHash{m.off, m.len, m.h}
	}
	if err := proveSplice(a.id, rec, d, p.runs, members, residue); err != nil {
		return nil, err
	}
	if a.rebuildAll {
		got, err := a.BuildRecipe(ctx, rec, io.Discard)
		if err != nil {
			return nil, err
		}
		if got.ID != d.ID || got.Size != d.Size {
			return nil, fmt.Errorf("built %s (%d bytes), not the original", got.ID, got.Size)
		}
	}
	return rec, nil
}

// reread copies member m from src to scratch space, checking it is what the pass hashed.
func (a *Archive) reread(src *source, m *passMember) (TempFile, error) {
	f, err := a.store.CreateBlobTemp()
	if err != nil {
		return nil, err
	}
	dg := a.newDigester(-1)
	_, err = io.CopyBuffer(io.MultiWriter(f, dg), io.NewSectionReader(src, m.off, m.len), make([]byte, min(m.len, passBuffer)+1))
	if err == nil {
		if dg.Sum().ID != m.h {
			err = fmt.Errorf("reassemble: %s %w", m.entry.Path, errChanged)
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
}

// layoutSplice lays out a streamed container as splice.Builder does for its analyzer: each
// run of the container's own bytes a literal, each member all of its input, the same input
// once. The residue, if any, is to be input 0, before inputs; inputOf, each member's input, is
// numbered so.
func layoutSplice(runs []run, members []spanInput) (segs [][3]int64, residue []byte, inputs []InputSpec, inputOf []int) {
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
		inputOf = append(inputOf, i)
	}
	literal(1<<63 - 1)
	residue = l.Residue.Bytes()
	if len(residue) > 0 {
		for i := range inputOf {
			inputOf[i]++
		}
	}
	return l.Final(), residue, inputs, inputOf
}

// spanHash is a member span and the identity hash of the bytes the pass read there.
type spanHash struct {
	off, len int64
	h        Hash
}

// proveSplice checks, with no I/O, that rec builds the container a pass read as d, whose
// own bytes were runs and whose members were members: the spans tile the container, the
// segments tile the target, each member segment is all of an input with the identity hash
// (of hash id) the pass took of exactly that span, and every other segment is zeros or residue (an inline
// input, or residue's object) equal to the bytes the pass kept there.
func proveSplice(id HashAlgo, rec *Recipe, d Digests, runs []run, members []spanHash, residue []byte) error {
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
	resRef := Ref{id.Sum(residue), int64(len(residue))}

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
				ok = pc.b == nil && pc.off == o && pc.len == n && pc.h == spec.Ref.ID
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
