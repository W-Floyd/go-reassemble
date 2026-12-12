package reassemble

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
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
		s := a.newSession(a.analyzers())
		d, src, err = a.ingest(ctx, r, hint, 0, s, nil)
		if src != nil {
			src.Discard()
		}
		if err != nil {
			return err
		}
		return a.retryOpaque(ctx, s)
	})
	return d, err
}

// retryOpaque gives what this ingest left opaque another try once anything was remembered
// during it (Emitter.Remember): members are ingested concurrently, so the one that holds a
// key may finish after the one it opens. Analyzers are refreshed, so only a Refresher whose
// fingerprint moved retries anything; it repeats while each round still remembers more.
func (a *Archive) retryOpaque(ctx context.Context, s *session) error {
	for round := 0; round < 8 && a.notes.Load() != s.notes; round++ {
		s.notes = a.notes.Load()
		ans := a.analyzers()
		s.mu.Lock()
		opaque := s.opaque
		s.opaque = nil
		s.mu.Unlock()
		for _, o := range opaque {
			if rs, err := a.store.Recipes(o.h); err != nil {
				return err
			} else if len(rs) > 0 {
				continue // opened meanwhile
			}
			if _, err := a.store.BlobSize(o.h); errors.Is(err, ErrNotFound) {
				continue
			} else if err != nil {
				return err
			}
			tried, err := a.store.Tried(o.h, o.hint.Kind)
			if err != nil {
				return err
			}
			if !slices.ContainsFunc(ans.keys, func(k string) bool { return !slices.Contains(tried, k) }) {
				s.mu.Lock()
				s.opaque = append(s.opaque, o) // nothing new to try yet; a later round may
				s.mu.Unlock()
				continue
			}
			sub := a.newSession(ans)
			ok, err := a.rescanBlob(ctx, o.h, o.hint, sub)
			if err != nil {
				return err
			}
			s.mu.Lock()
			s.opaque = append(s.opaque, sub.opaque...)
			if !ok {
				s.opaque = append(s.opaque, o)
			}
			s.mu.Unlock()
			if ok && !a.keepBlobs {
				a.logf("%s %s: opened with what this ingest remembered", o.h, o.hint.Path)
				if err := a.store.DeleteBlob(o.h); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// session is one top-level ingest's state, shared by the goroutines ingesting its children.
type session struct {
	analyzers       // read only
	notes     int64 // Archive.notes when it began, or last retried what it left opaque

	mu sync.Mutex
	// recorded are the objects this ingest found at a path. They are not delta bases for
	// each other: numbered siblings (many/f1, many/f2) share a path key, and the search is
	// for the same file in an earlier release.
	recorded map[Hash]bool
	opaque   []opaqueObject // what analysis left as blobs, for retryOpaque
}

type opaqueObject struct {
	h    Hash
	hint Hint
}

func (a *Archive) newSession(an analyzers) *session {
	return &session{recorded: map[Hash]bool{}, analyzers: an, notes: a.notes.Load()}
}

// ancestors are the objects being decomposed above one: an object nested in itself is
// stored whole. Siblings are ingested at once, so this is per chain, not per session.
type ancestors struct {
	h  Hash
	up *ancestors
}

func (c *ancestors) has(h Hash) bool {
	for ; c != nil; c = c.up {
		if c.h == h {
			return true
		}
	}
	return false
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
		s.mu.Lock()
		s.recorded[h] = true
		s.mu.Unlock()
	}
	return a.recordPath(hint, h)
}

// ingest returns r's bytes, for the caller to discard, unless they became a blob.
func (a *Archive) ingest(ctx context.Context, r io.Reader, hint Hint, depth int, s *session, anc *ancestors) (_ Digests, kept *source, _ error) {
	// The caller's own object gets every digest in this one pass: Ingest returns them. Below
	// it, SHA-256 alone says whether an object is stored, as most of what ingest meets is.
	full := depth == 0
	src, d, err := a.open(r, full)
	if err != nil {
		return Digests{}, nil, err
	}
	defer func() {
		if kept == nil {
			src.Discard()
		}
	}()
	ok, err := a.Exists(d.SHA256)
	if err != nil || ok {
		if err == nil {
			err = a.record(s, hint, d.SHA256)
		}
		return d, src, err
	}
	adopt := func() (Digests, *source, error) {
		d, err := a.adopt(src, d, full)
		if err != nil {
			return d, nil, err
		}
		return d, nil, a.record(s, hint, d.SHA256)
	}
	// An object nested in itself, or nested too deep, is stored as it is.
	if anc.has(d.SHA256) || depth >= a.maxDepth {
		return adopt()
	}

	obj := &fileObject{a: a, src: src, d: d, full: full, hint: hint}
	ok, err = a.decompose(ctx, obj, depth, s, &ancestors{d.SHA256, anc})
	if err != nil {
		return Digests{}, nil, err
	}
	if !ok && !a.noDeltas && hint.Path != "" {
		cands, err := a.store.Paths(hintKey(hint))
		if err != nil {
			return Digests{}, nil, err
		}
		s.mu.Lock()
		cands = slices.DeleteFunc(cands, func(c Hash) bool { return s.recorded[c] })
		s.mu.Unlock()
		if len(cands) > deltaCandidates {
			cands = cands[len(cands)-deltaCandidates:]
		}
		if ok, err = a.tryDelta(ctx, obj, cands); err != nil {
			return Digests{}, nil, err
		}
	}
	if !ok {
		s.mu.Lock()
		s.opaque = append(s.opaque, opaqueObject{d.SHA256, hint})
		s.mu.Unlock()
	}
	// A recipe took every digest if one verified; a leaf takes them as it is copied.
	d, full = obj.d, obj.full
	if !ok || a.keepBlobs {
		return adopt()
	}
	return d, src, a.record(s, hint, d.SHA256)
}

// decompose tries the analyzers on obj in turn, and stores the first recipe that verifies.
// Analyzers recorded as having left obj opaque under its hint's kind are skipped; if none
// decomposes it, the rest are recorded too.
// anc are obj and the objects above it.
func (a *Archive) decompose(ctx context.Context, obj Object, depth int, s *session, anc *ancestors) (bool, error) {
	d, hint := named(obj), obj.Hint()
	tried, err := a.store.Tried(d.SHA256, hint.Kind)
	if err != nil {
		return false, err
	}
	head := make([]byte, min(d.Size, headSize))
	if _, err := obj.ReadAt(head, 0); err != nil && err != io.EOF {
		return false, err
	}
	em := &emitter{a: a, depth: depth + 1, s: s, anc: anc}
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
	actx, cancel := context.WithCancel(ctx)
	em.ctx = actx
	p, err := an.Analyze(actx, obj, em)
	if err != nil {
		cancel() // children it started and no longer needs
	}
	em.wait()
	cancel()
	em.ctx = nil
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
	full, err := fullDigests(obj)
	if err != nil {
		return nil, err
	}
	rec := &Recipe{
		Schema: SchemaVersion,
		Target: TargetOf(full),
		Op:     p.Op.String(),
		Params: params,
		Inputs: inputs,
		Meta:   &Meta{Analyzer: an.ID().String(), Tool: a.tool, Created: a.now().UTC().Format(time.RFC3339), Entries: p.Entries},
	}
	got, err := a.buildRecipe(ctx, rec, io.Discard, false)
	if err != nil {
		return nil, err
	}
	if got.SHA256 != full.SHA256 || got.Size != full.Size {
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

// open makes r a source and names it: its digests hold SHA-256 and size only unless full,
// since most of what ingest meets is already stored and SHA-256 alone says so.
func (a *Archive) open(r io.Reader, full bool) (*source, Digests, error) {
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
			dg := digester(full)
			if _, err := io.Copy(dg, io.NewSectionReader(ra, start, end-start)); err != nil {
				return nil, Digests{}, err
			}
			return &source{ReaderAt: io.NewSectionReader(ra, start, end-start), size: end - start}, dg.Sum(), nil
		}
	}
	f, d, err := a.spool(r, full)
	if err != nil {
		return nil, Digests{}, err
	}
	return &source{ReaderAt: f, size: d.Size, tmp: f}, d, nil
}

func digester(full bool) digestWriter {
	if full {
		return NewDigester()
	}
	return newSHA256Digester()
}

// adopt stores src as the blob of d, returning every digest: those d lacks, unless full,
// are taken now. Bytes read in place are copied, and checked: the caller's file may have
// changed since it was hashed. The copy is the read that takes the missing digests, so a
// leaf nothing decomposes is read twice in all (named, then copied); a spooled one is read
// again from scratch space, not from its source.
func (a *Archive) adopt(src *source, d Digests, full bool) (Digests, error) {
	if src.tmp != nil {
		if !full {
			var err error
			if d, err = a.digests(src, d); err != nil {
				return d, err
			}
		}
		return d, a.store.AdoptBlob(src.tmp, d)
	}
	f, err := a.store.CreateTemp()
	if err != nil {
		return d, err
	}
	dg := digester(!full)
	_, err = io.Copy(io.MultiWriter(f, dg), io.NewSectionReader(src, 0, src.size))
	got := dg.Sum()
	if err == nil && (got.Size != d.Size || got.SHA256 != d.SHA256) {
		err = fmt.Errorf("reassemble: %s changed during ingest", d.SHA256)
	}
	if err != nil {
		f.Discard()
		return d, err
	}
	if !full {
		d = got
	}
	return d, a.store.AdoptBlob(f, d)
}

// spool copies r to the store's scratch space, taking its SHA-256 (every digest if full) on
// the way.
func (a *Archive) spool(r io.Reader, full bool) (TempFile, Digests, error) {
	f, err := a.store.CreateTemp()
	if err != nil {
		return nil, Digests{}, err
	}
	dg := digester(full)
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

// fileObject is an object being ingested. Its SHA-1 and MD5 are taken the first time a
// recipe needs them (fullDigests): a leaf that nothing decomposes takes them as it is
// copied into the store instead, saving a read of it.
type fileObject struct {
	a    *Archive
	src  *source
	d    Digests // SHA-256 and size only, until full
	full bool
	hint Hint

	once sync.Once
	err  error
}

func (o *fileObject) ReadAt(p []byte, off int64) (int, error) { return o.src.ReadAt(p, off) }
func (o *fileObject) Size() int64                             { return o.d.Size }
func (o *fileObject) Hint() Hint                              { return o.hint }

// Digests is every digest, taken if need be; see fullDigests for the error.
func (o *fileObject) Digests() Digests {
	o.complete()
	return o.d
}

func (o *fileObject) complete() error {
	o.once.Do(func() {
		if !o.full {
			var d Digests
			if d, o.err = o.a.digests(o.src, o.d); o.err == nil {
				o.d, o.full = d, true
			}
		}
	})
	return o.err
}

// fullDigests is obj's every digest, for a recipe's target.
func fullDigests(obj Object) (Digests, error) {
	if o, ok := obj.(*fileObject); ok {
		err := o.complete()
		return o.d, err
	}
	return obj.Digests(), nil
}

// named is obj's SHA-256 and size, which is all that finding it needs: taking the rest of a
// fileObject's digests is a read of it.
func named(obj Object) Digests {
	if o, ok := obj.(*fileObject); ok {
		return o.d
	}
	return obj.Digests()
}

type emitter struct {
	a     *Archive
	ctx   context.Context // the proposal under way's; children see it cancelled with it
	depth int
	s     *session
	anc   *ancestors // the object being decomposed, and those above it

	mu      sync.Mutex
	held    []heldFile
	pending sync.WaitGroup // ChildAsync children not yet done
}

type heldFile struct {
	hash Hash
	src  *source
}

func (e *emitter) Child(r io.Reader, hint Hint) (InputSpec, error) {
	d, src, err := e.a.ingest(e.ctx, r, hint, e.depth, e.s, e.anc)
	if src != nil {
		if err == nil && e.a.hold(d.SHA256, src, d.Size) {
			e.mu.Lock()
			e.held = append(e.held, heldFile{d.SHA256, src})
			e.mu.Unlock()
		} else {
			src.Discard()
		}
	}
	if err != nil {
		return InputSpec{}, err
	}
	return RefTo(d.SHA256, d.Size), nil
}

func (e *emitter) ChildAsync(r io.Reader, hint Hint) func() (InputSpec, error) {
	select {
	case e.a.slots <- struct{}{}:
	default:
		in, err := e.Child(r, hint)
		return func() (InputSpec, error) { return in, err }
	}
	var in InputSpec
	var err error
	done := make(chan struct{})
	e.pending.Add(1)
	go func() {
		defer e.pending.Done()
		in, err = e.Child(r, hint)
		<-e.a.slots
		close(done)
	}()
	return func() (InputSpec, error) {
		<-done
		return in, err
	}
}

// wait returns once every ChildAsync child has finished.
func (e *emitter) wait() { e.pending.Wait() }

// release lets go of the children's bytes once the parent's proposals are settled.
func (e *emitter) release() {
	e.wait()
	for _, h := range e.held {
		e.a.release(h.hash)
		h.src.Discard()
	}
	e.held = nil
}

func (e *emitter) Raw(r io.Reader) (InputSpec, error) {
	src, d, err := e.a.open(r, false)
	if err != nil {
		return InputSpec{}, err
	}
	defer src.Discard()
	if ok, err := e.a.Exists(d.SHA256); err != nil || ok {
		return RefTo(d.SHA256, d.Size), err
	}
	if d, err = e.a.adopt(src, d, false); err != nil {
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
	e.a.notes.Add(1)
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
