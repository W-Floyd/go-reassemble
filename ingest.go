package reassemble

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// headSize is how much of an object analyzers' Sniff sees: enough for tar's magic at 257
// and most other formats' headers.
const headSize = 64 << 10

// Ingest stores r and decomposes it with the registry's analyzers, recursively. A recipe is
// stored only after it has been built and its output matched the original's SHA-256. The
// original's bytes are then dropped, unless WithKeepBlobs; with no verified recipe they are
// stored as a blob.
//
// Children are stored as they are found, so a proposal that then fails verification leaves
// them behind, unreferenced, until a GC.
func (a *Archive) Ingest(ctx context.Context, r io.Reader, hint Hint) (d Digests, err error) {
	err = a.batch(func() error {
		var src *source
		d, src, err = a.ingest(ctx, r, hint, 0, a.newSession(a.analyzers()))
		if src != nil {
			src.Discard()
		}
		return err
	})
	return d, err
}

// session is one top-level ingest's state.
type session struct {
	active map[Hash]bool // objects being decomposed: one nested in itself is stored whole
	// recorded are the objects this ingest found at a path. They are not delta bases for
	// each other: numbered siblings (many/f1, many/f2) share a path key, and the search is
	// for the same file in an earlier release.
	recorded map[Hash]bool
	analyzers
}

func (a *Archive) newSession(an analyzers) *session {
	return &session{active: map[Hash]bool{}, recorded: map[Hash]bool{}, analyzers: an}
}

// analyzers are the registry's, with their keys: a Fingerprinter's can be costly, so they
// are found once per ingest or rescan.
type analyzers struct {
	list []Analyzer
	keys []string
}

func (a *Archive) analyzers() analyzers {
	list := a.reg.Analyzers()
	keys := make([]string, len(list))
	for i, an := range list {
		if r, ok := an.(Refresher); ok {
			an = r.Refresh(a.store)
			list[i] = an
		}
		keys[i] = analyzerKey(an)
	}
	return analyzers{list, keys}
}

func (a *Archive) record(s *session, hint Hint, h Hash) error {
	if hint.Path != "" {
		s.recorded[h] = true
	}
	return a.recordPath(hint, h)
}

// ingest returns r's bytes, for the caller to discard, unless they became a blob.
func (a *Archive) ingest(ctx context.Context, r io.Reader, hint Hint, depth int, s *session) (_ Digests, kept *source, _ error) {
	src, d, err := a.open(r)
	if err != nil {
		return Digests{}, nil, err
	}
	defer func() {
		if kept == nil {
			src.Discard()
		}
	}()
	ok, err := a.Exists(d.SHA256)
	if err == nil && (!ok || depth == 0) {
		// Only now, for a new object (or the caller's own), are SHA-1 and MD5 worth taking.
		d, err = a.digests(src, d)
	}
	if err != nil || ok {
		if err == nil {
			err = a.record(s, hint, d.SHA256)
		}
		return d, src, err
	}
	adopt := func() (Digests, *source, error) {
		if err := a.adopt(src, d); err != nil {
			return d, nil, err
		}
		return d, nil, a.record(s, hint, d.SHA256)
	}
	// An object nested in itself, or nested too deep, is stored as it is.
	if s.active[d.SHA256] || depth >= a.maxDepth {
		return adopt()
	}
	s.active[d.SHA256] = true
	defer delete(s.active, d.SHA256)

	obj := &fileObject{src, d, hint}
	ok, err = a.decompose(ctx, obj, depth, s)
	if err != nil {
		return Digests{}, nil, err
	}
	if !ok && !a.noDeltas && hint.Path != "" {
		cands, err := a.store.Paths(hintKey(hint))
		if err != nil {
			return Digests{}, nil, err
		}
		cands = slices.DeleteFunc(cands, func(c Hash) bool { return s.recorded[c] })
		if len(cands) > deltaCandidates {
			cands = cands[len(cands)-deltaCandidates:]
		}
		if ok, err = a.tryDelta(ctx, obj, cands); err != nil {
			return Digests{}, nil, err
		}
	}
	if !ok || a.keepBlobs {
		return adopt()
	}
	return d, src, a.record(s, hint, d.SHA256)
}

// decompose tries the analyzers on obj in turn, and stores the first recipe that verifies.
// Analyzers recorded as having left obj opaque under its hint's kind are skipped; if none
// decomposes it, the rest are recorded too.
func (a *Archive) decompose(ctx context.Context, obj Object, depth int, s *session) (bool, error) {
	d, hint := obj.Digests(), obj.Hint()
	tried, err := a.store.Tried(d.SHA256, hint.Kind)
	if err != nil {
		return false, err
	}
	head := make([]byte, min(d.Size, headSize))
	if _, err := obj.ReadAt(head, 0); err != nil && err != io.EOF {
		return false, err
	}
	em := &emitter{a: a, ctx: ctx, depth: depth + 1, s: s}
	defer em.release()
	var keys []string
	for i, an := range s.list {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		key := s.keys[i]
		if slices.Contains(tried, key) {
			continue
		}
		keys = append(keys, key)
		if !an.Sniff(head, d.Size, hint) {
			continue
		}
		rec, err := a.propose(ctx, an, obj, em)
		if err != nil {
			a.logf("%s %s: %s rejected: %v", d.SHA256, hint.Path, an.ID(), err)
			continue
		}
		if _, err := a.store.PutRecipe(rec); err != nil {
			return false, err
		}
		a.logf("%s %s: %s", d.SHA256, hint.Path, rec.Op)
		return true, nil
	}
	if len(keys) == 0 {
		return false, nil
	}
	return false, a.store.AddTried(d.SHA256, hint.Kind, keys)
}

// propose runs an analyzer and verifies its proposal by building it.
func (a *Archive) propose(ctx context.Context, an Analyzer, obj Object, em *emitter) (*Recipe, error) {
	p, err := an.Analyze(ctx, obj, em)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errors.New("no proposal")
	}
	params, err := json.Marshal(p.Params)
	if err != nil {
		return nil, err
	}
	if params, err = Canonical(params); err != nil {
		return nil, err
	}
	inputs := p.Inputs
	if inputs == nil {
		inputs = []InputSpec{}
	}
	rec := &Recipe{
		Schema: SchemaVersion,
		Target: TargetOf(obj.Digests()),
		Op:     p.Op.String(),
		Params: params,
		Inputs: inputs,
		Meta:   &Meta{Analyzer: an.ID().String(), Tool: a.tool, Created: a.now().UTC().Format(time.RFC3339), Entries: p.Entries},
	}
	got, err := a.buildRecipe(ctx, rec, io.Discard, false)
	if err != nil {
		return nil, err
	}
	if want := obj.Digests(); got.SHA256 != want.SHA256 || got.Size != want.Size {
		return nil, fmt.Errorf("built %s (%d bytes), not the original", got.SHA256, got.Size)
	}
	return rec, nil
}

// source is an object's bytes during ingest: read in place when its reader can be read at
// offsets (a file, or a section of a parent being decomposed), and otherwise spooled to the
// store's scratch space. Reading in place saves writing and rereading a copy, which for a
// multi-GB image was a quarter of ingest.
type source struct {
	io.ReaderAt
	size int64
	tmp  TempFile // nil when in place
}

func (s *source) Discard() {
	if s.tmp != nil {
		s.tmp.Discard()
	}
}

// open makes r a source and names it: its digests hold SHA-256 and size only, since most of
// what ingest meets is already stored and SHA-256 alone says so; digests adds the rest.
func (a *Archive) open(r io.Reader) (*source, Digests, error) {
	if ra, ok := r.(interface {
		io.ReaderAt
		io.Seeker
	}); ok {
		// Pipes are files too, but cannot seek: those are spooled.
		start, err := ra.Seek(0, io.SeekCurrent)
		var end int64
		if err == nil {
			end, err = ra.Seek(0, io.SeekEnd)
		}
		if err == nil {
			dg := newSHA256Digester()
			if _, err := io.Copy(dg, io.NewSectionReader(ra, start, end-start)); err != nil {
				return nil, Digests{}, err
			}
			return &source{ReaderAt: io.NewSectionReader(ra, start, end-start), size: end - start}, dg.Sum(), nil
		}
	}
	f, d, err := a.spool(r)
	if err != nil {
		return nil, Digests{}, err
	}
	return &source{ReaderAt: f, size: d.Size, tmp: f}, d, nil
}

// adopt stores src as the blob of d. Bytes read in place are copied, and checked: the
// caller's file may have changed since it was hashed. SHA-256 alone shows that, so the copy
// skips the slower MD5 and SHA-1 the first pass already took.
func (a *Archive) adopt(src *source, d Digests) error {
	if src.tmp != nil {
		return a.store.AdoptBlob(src.tmp, d)
	}
	f, err := a.store.CreateTemp()
	if err != nil {
		return err
	}
	dg := newSHA256Digester()
	_, err = io.Copy(io.MultiWriter(f, dg), io.NewSectionReader(src, 0, src.size))
	if got := dg.Sum(); err == nil && (got.Size != d.Size || got.SHA256 != d.SHA256) {
		err = fmt.Errorf("reassemble: %s changed during ingest", d.SHA256)
	}
	if err != nil {
		f.Discard()
		return err
	}
	return a.store.AdoptBlob(f, d)
}

// spool copies r to the store's scratch space, taking its SHA-256 on the way.
func (a *Archive) spool(r io.Reader) (TempFile, Digests, error) {
	f, err := a.store.CreateTemp()
	if err != nil {
		return nil, Digests{}, err
	}
	dg := newSHA256Digester()
	if _, err := io.Copy(io.MultiWriter(f, dg), r); err != nil {
		f.Discard()
		return nil, Digests{}, err
	}
	return f, dg.Sum(), nil
}

// digests reads src again for every digest, and checks it still has the SHA-256 open took.
func (a *Archive) digests(src *source, d Digests) (Digests, error) {
	dg := NewDigester()
	if _, err := io.Copy(dg, io.NewSectionReader(src, 0, src.size)); err != nil {
		return Digests{}, err
	}
	full := dg.Sum()
	if full.SHA256 != d.SHA256 || full.Size != d.Size {
		return Digests{}, fmt.Errorf("reassemble: %s changed during ingest", d.SHA256)
	}
	return full, nil
}

type fileObject struct {
	f    io.ReaderAt
	d    Digests
	hint Hint
}

func (o *fileObject) ReadAt(p []byte, off int64) (int, error) { return o.f.ReadAt(p, off) }
func (o *fileObject) Size() int64                             { return o.d.Size }
func (o *fileObject) Digests() Digests                        { return o.d }
func (o *fileObject) Hint() Hint                              { return o.hint }

type emitter struct {
	a     *Archive
	ctx   context.Context
	depth int
	s     *session
	held  []heldFile
}

type heldFile struct {
	hash Hash
	src  *source
}

func (e *emitter) Child(r io.Reader, hint Hint) (InputSpec, error) {
	d, src, err := e.a.ingest(e.ctx, r, hint, e.depth, e.s)
	if src != nil {
		if err == nil && e.a.hold(d.SHA256, src, d.Size) {
			e.held = append(e.held, heldFile{d.SHA256, src})
		} else {
			src.Discard()
		}
	}
	if err != nil {
		return InputSpec{}, err
	}
	return RefTo(d.SHA256, d.Size), nil
}

// release lets go of the children's bytes once the parent's proposals are settled.
func (e *emitter) release() {
	for _, h := range e.held {
		e.a.release(h.hash)
		h.src.Discard()
	}
	e.held = nil
}

func (e *emitter) Raw(r io.Reader) (InputSpec, error) {
	src, d, err := e.a.open(r)
	if err != nil {
		return InputSpec{}, err
	}
	defer src.Discard()
	if ok, err := e.a.Exists(d.SHA256); err != nil || ok {
		return RefTo(d.SHA256, d.Size), err
	}
	if d, err = e.a.digests(src, d); err != nil {
		return InputSpec{}, err
	}
	if err := e.a.adopt(src, d); err != nil {
		return InputSpec{}, err
	}
	return RefTo(d.SHA256, d.Size), e.a.store.AddTried(d.SHA256, "", []string{rawKey})
}

// rawKey marks an object Raw stored, such as an op's encoding of its own parameters, as
// not for analysis: rescan leaves it unopened. The same bytes also found as a child with
// no hint kind are left too.
const rawKey = "raw"

func (e *emitter) Data(b []byte) (InputSpec, error) {
	if len(b) > MaxInline {
		return InputSpec{}, fmt.Errorf("reassemble: %d bytes inline, over %d", len(b), MaxInline)
	}
	return InputSpec{Data: append([]byte{}, b...)}, nil
}

func (e *emitter) Remember(ns string, values ...string) error {
	return e.a.store.AddNote(ns, values)
}

func (e *emitter) Recall(ns string) ([]string, error) {
	return e.a.store.Note(ns)
}

func (e *emitter) Known(d Digest) ([]InputSpec, error) {
	hs, err := e.a.store.Lookup(d)
	if err != nil {
		return nil, err
	}
	var out []InputSpec
	for _, h := range hs {
		size, err := e.a.Size(h)
		if err != nil {
			return nil, err
		}
		out = append(out, RefTo(h, size))
	}
	return out, nil
}
