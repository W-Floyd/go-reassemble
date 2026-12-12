package reassemble

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
		var f TempFile
		d, f, err = a.ingest(ctx, r, hint, 0, map[Hash]bool{})
		if f != nil {
			f.Discard()
		}
		return err
	})
	return d, err
}

// ingest returns r's spooled bytes, for the caller to discard, unless they became a blob.
func (a *Archive) ingest(ctx context.Context, r io.Reader, hint Hint, depth int, active map[Hash]bool) (_ Digests, kept TempFile, _ error) {
	f, d, err := a.spool(r)
	if err != nil {
		return Digests{}, nil, err
	}
	defer func() {
		if kept == nil {
			f.Discard()
		}
	}()
	if ok, err := a.Exists(d.SHA256); err != nil || ok {
		if err == nil {
			err = a.recordPath(hint, d.SHA256)
		}
		return d, f, err
	}
	adopt := func() (Digests, TempFile, error) {
		if err := a.store.AdoptBlob(f, d); err != nil {
			return d, nil, err
		}
		return d, nil, a.recordPath(hint, d.SHA256)
	}
	// An object nested in itself, or nested too deep, is stored as it is.
	if active[d.SHA256] || depth >= a.maxDepth {
		return adopt()
	}
	active[d.SHA256] = true
	defer delete(active, d.SHA256)

	obj := &fileObject{f, d, hint}
	ok, err := a.decompose(ctx, obj, depth, active)
	if err != nil {
		return Digests{}, nil, err
	}
	if !ok && !a.noDeltas && hint.Path != "" {
		cands, err := a.store.Paths(hintKey(hint))
		if err != nil {
			return Digests{}, nil, err
		}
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
	return d, f, a.recordPath(hint, d.SHA256)
}

// decompose tries the analyzers on obj in turn, and stores the first recipe that verifies.
func (a *Archive) decompose(ctx context.Context, obj Object, depth int, active map[Hash]bool) (bool, error) {
	d, hint := obj.Digests(), obj.Hint()
	head := make([]byte, min(d.Size, headSize))
	if _, err := obj.ReadAt(head, 0); err != nil && err != io.EOF {
		return false, err
	}
	em := &emitter{a: a, ctx: ctx, depth: depth + 1, active: active}
	defer em.release()
	for _, an := range a.reg.Analyzers() {
		if err := ctx.Err(); err != nil {
			return false, err
		}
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
	return false, nil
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
	got, err := a.BuildRecipe(ctx, rec, io.Discard)
	if err != nil {
		return nil, err
	}
	if got != obj.Digests() {
		return nil, fmt.Errorf("built %s (%d bytes), not the original", got.SHA256, got.Size)
	}
	return rec, nil
}

// spool copies r to the store's scratch space, hashing it on the way.
func (a *Archive) spool(r io.Reader) (TempFile, Digests, error) {
	f, err := a.store.CreateTemp()
	if err != nil {
		return nil, Digests{}, err
	}
	dg := NewDigester()
	if _, err := io.Copy(io.MultiWriter(f, dg), r); err != nil {
		f.Discard()
		return nil, Digests{}, err
	}
	return f, dg.Sum(), nil
}

type fileObject struct {
	f    TempFile
	d    Digests
	hint Hint
}

func (o *fileObject) ReadAt(p []byte, off int64) (int, error) { return o.f.ReadAt(p, off) }
func (o *fileObject) Size() int64                             { return o.d.Size }
func (o *fileObject) Digests() Digests                        { return o.d }
func (o *fileObject) Hint() Hint                              { return o.hint }

type emitter struct {
	a      *Archive
	ctx    context.Context
	depth  int
	active map[Hash]bool
	held   []heldFile
}

type heldFile struct {
	hash Hash
	f    TempFile
}

func (e *emitter) Child(r io.Reader, hint Hint) (InputSpec, error) {
	d, f, err := e.a.ingest(e.ctx, r, hint, e.depth, e.active)
	if f != nil {
		if err == nil && e.a.hold(d.SHA256, f, d.Size) {
			e.held = append(e.held, heldFile{d.SHA256, f})
		} else {
			f.Discard()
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
		h.f.Discard()
	}
	e.held = nil
}

func (e *emitter) Raw(r io.Reader) (InputSpec, error) {
	f, d, err := e.a.spool(r)
	if err != nil {
		return InputSpec{}, err
	}
	defer f.Discard()
	if ok, err := e.a.Exists(d.SHA256); err != nil || ok {
		return RefTo(d.SHA256, d.Size), err
	}
	return RefTo(d.SHA256, d.Size), e.a.store.AdoptBlob(f, d)
}

func (e *emitter) Data(b []byte) (InputSpec, error) {
	if len(b) > MaxInline {
		return InputSpec{}, fmt.Errorf("reassemble: %d bytes inline, over %d", len(b), MaxInline)
	}
	return InputSpec{Data: append([]byte{}, b...)}, nil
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
