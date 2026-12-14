package reassemble

import (
	"context"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

// AliasReport says what an alias run did.
type AliasReport struct {
	Objects int   // objects read, each lacking some kind
	Bytes   int64 // their bytes
	Added   int   // alias rows recorded
	Failed  int   // objects that could not be read; the error names the first
	Elapsed time.Duration
}

// aliasBatch is how many objects' aliases are committed at once.
const aliasBatch = 256

// Aliases computes, for every object stored but synthetic ones (Hint.Synthetic, and raw
// data), each alias kind of the store's settings (AliasKinds and OptionalAliasKinds) that
// it lacks. Objects are read WithConcurrency at once, each once, with all
// its missing kinds taken from that read: a blob from the store, anything else by building
// it, streamed. An object's identity hash is taken from the same read, and its aliases are
// recorded only if it matches: what was read is the object.
func (a *Archive) Aliases(ctx context.Context) (AliasReport, error) {
	sizes := map[Hash]int64{}
	if err := a.store.Blobs(func(h Hash, size int64) error { sizes[h] = size; return nil }); err != nil {
		return AliasReport{}, err
	}
	if err := a.store.AllRecipes(func(r *Recipe) error { sizes[r.Target.ID] = r.Target.Size; return nil }); err != nil {
		return AliasReport{}, err
	}
	return a.aliases(ctx, sizes, nil, true)
}

// AliasesFrom is Aliases for roots and every object their recipes build from: what an
// ingest of roots stored, and part of it, so of AliasKinds only. known holds bytes believed
// to be some of those objects, such as the files just ingested, read instead of building
// them if they still match.
func (a *Archive) AliasesFrom(ctx context.Context, roots []Hash, known map[Hash]io.ReaderAt) (AliasReport, error) {
	sizes := map[Hash]int64{}
	stack := slices.Clone(roots)
	for len(stack) > 0 {
		h := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if _, ok := sizes[h]; ok {
			continue
		}
		size, err := a.Size(h)
		if err != nil {
			return AliasReport{}, err
		}
		sizes[h] = size
		rs, err := a.store.Recipes(h)
		if err != nil {
			return AliasReport{}, err
		}
		for _, r := range rs {
			for _, in := range r.Inputs {
				if in.Ref != nil {
					stack = append(stack, in.Ref.ID)
				}
			}
		}
	}
	return a.aliases(ctx, sizes, known, false)
}

type aliasResult struct {
	h    Hash
	size int64
	as   []Alias
	read bool
	err  error
}

// aliasKinds is the store's kinds, and the optional ones not among them, less the identity.
func (a *Archive) aliasKinds() (kinds, optional []DigestKind, err error) {
	if kinds, err = a.store.AliasKinds(); err != nil {
		return nil, nil, err
	}
	if optional, err = a.store.OptionalAliasKinds(); err != nil {
		return nil, nil, err
	}
	kinds = aliasKindsFor(a.id, kinds)
	optional = slices.DeleteFunc(aliasKindsFor(a.id, optional), func(k DigestKind) bool { return slices.Contains(kinds, k) })
	return kinds, optional, nil
}

func (a *Archive) aliases(ctx context.Context, sizes map[Hash]int64, known map[Hash]io.ReaderAt, optional bool) (AliasReport, error) {
	start := time.Now()
	var rep AliasReport
	syn, err := a.syntheticSet()
	if err != nil {
		return rep, err
	}
	for h := range syn {
		delete(sizes, h)
	}
	kinds, opt, err := a.aliasKinds()
	if err != nil {
		return rep, err
	}
	if optional {
		kinds = append(kinds, opt...)
	}
	if len(kinds) == 0 {
		return rep, nil
	}
	var prog *progress // reported if large enough to take a while
	var total int64
	for _, n := range sizes {
		total += n
	}
	if total >= a.progressMin {
		ids := make([]Hash, 0, len(sizes))
		for h := range sizes {
			ids = append(ids, h)
		}
		prog = newProgress(a, "aliases", ids, sizes)
		defer prog.stop()
		ctx = context.WithValue(ctx, taskKey{}, prog.task)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	work := make(chan Hash)
	results := make(chan aliasResult, a.jobs)
	var wg sync.WaitGroup
	for range a.jobs {
		wg.Go(func() {
			for h := range work {
				prog.begin(h)
				results <- a.aliasOne(ctx, h, sizes[h], kinds, known[h], nil, nil)
				prog.end(h)
			}
		})
	}
	go func() {
		defer close(work)
		for h := range sizes {
			select {
			case work <- h:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	var firstErr error
	var pending []aliasResult
	flush := func() error {
		if len(pending) == 0 {
			return nil
		}
		err := a.batch(func() error {
			for _, r := range pending {
				if err := a.store.AddAliases(r.h, r.size, r.as); err != nil {
					return err
				}
			}
			return nil
		})
		pending = pending[:0]
		return err
	}
	for r := range results {
		switch {
		case r.err != nil:
			rep.Failed++
			a.logf("%s: aliases: %v", r.h, r.err)
			if firstErr == nil {
				firstErr = fmt.Errorf("reassemble: aliases of %s: %w", r.h, r.err)
			}
		case r.read:
			rep.Objects++
			rep.Bytes += r.size
			rep.Added += len(r.as)
			pending = append(pending, r)
			if len(pending) == aliasBatch {
				if err := flush(); err != nil && firstErr == nil {
					firstErr = err
					cancel()
				}
			}
		}
	}
	if err := flush(); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := ctx.Err(); err != nil && firstErr == nil {
		firstErr = err
	}
	rep.Elapsed = time.Since(start)
	if rep.Failed > 1 {
		firstErr = fmt.Errorf("%d objects failed, the first: %w", rep.Failed, firstErr)
	}
	return rep, firstErr
}

// aliasOne computes the kinds h lacks, reading it from known if that still holds h. With a
// gate, hashing waits for cores it leaves free, and the build is paced by it; with drop,
// some kinds are optional.
func (a *Archive) aliasOne(ctx context.Context, h Hash, size int64, kinds []DigestKind, known io.ReaderAt, gate *idleGate, drop *aliasDrop) aliasResult {
	r := aliasResult{h: h, size: size}
	have, err := a.store.Aliases(h)
	if err != nil {
		r.err = err
		return r
	}
	missing := slices.DeleteFunc(slices.Clone(drop.keep(kinds)), func(k DigestKind) bool {
		return slices.ContainsFunc(have, func(x Alias) bool { return x.Kind == k })
	})
	if len(missing) == 0 {
		return r
	}
	want := Digests{h, size}
	var t *Task
	if size >= a.progressMin { // its bytes hashed, under the alias run or pool
		ctx, t = a.withTask(ctx, "alias", h.String(), size)
		defer t.End()
	}
	hasher := func() (*aliasHasher, io.Writer, func(), error) {
		t.Set(0, 0)
		ah, w, done, err := a.newHasher(ctx, missing, size, gate, drop)
		if t != nil && err == nil {
			w = &taskWriter{w: w, t: t}
		}
		return ah, w, done, err
	}
	if known != nil {
		ah, w, done, err := hasher()
		if err != nil {
			r.err = err
			return r
		}
		_, err = io.CopyBuffer(w, io.NewSectionReader(known, 0, size), make([]byte, min(size, passBuffer)+1))
		done()
		if d, as := ah.Sum(); err == nil && d == want {
			r.as, r.read = as, true
			return r
		}
	}
	p := a.planner()
	p.noHeld = gate != nil
	n, err := p.plan(h)
	if err != nil {
		r.err = err
		return r
	}
	ah, w, done, err := hasher()
	if err != nil {
		r.err = err
		return r
	}
	_, err = a.exec(ctx, n, w, digestNone)
	done()
	d, as := ah.Sum()
	if err == nil {
		err = built(n, d)
	}
	if err == nil && d != want {
		err = fmt.Errorf("built %d bytes, want %d", d.Size, size)
	}
	r.as, r.read, r.err = as, err == nil, err
	return r
}

// newHasher returns an alias hasher of kinds for an object of size bytes, the writer to read
// it into, and what ends the read. Behind a gate, writes wait for cores it leaves free, and a
// large object's hashes share as many goroutines as it grants cores.
func (a *Archive) newHasher(ctx context.Context, kinds []DigestKind, size int64, gate *idleGate, drop *aliasDrop) (*aliasHasher, io.Writer, func(), error) {
	if gate == nil {
		ah := newAliasHasher(a.id, kinds, size, 0, drop)
		return ah, writerOnly{ah}, func() {}, nil
	}
	gw := &gatedWriter{ctx: ctx, g: gate, cost: 1}
	if size > digestChunk {
		c, err := gate.acquireUpTo(ctx, len(kinds)+1)
		if err != nil {
			return nil, nil, nil, err
		}
		gw.cost, gw.held = c, true
	}
	gw.ah = newAliasHasher(a.id, kinds, size, gw.cost, drop)
	return gw.ah, gw, gw.end, nil
}
