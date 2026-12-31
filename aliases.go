package reassemble

import (
	"context"
	"errors"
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
	Failed  int   // objects that could not be read, less those a canceled run cut short; the error names the first
	Skipped int   // synthetic objects named to AliasesOf, which never get aliases
	// Provisional recipes the builds settled (Archive.Prove): an object built for its
	// aliases is built through its provisional recipe, proving it.
	Proofs  ProveReport
	Elapsed time.Duration
}

// aliasBatch is how many objects' aliases are committed at once.
const aliasBatch = 256

// Aliases computes, for every object stored but synthetic ones (Hint.Synthetic, and raw
// data), each alias kind of the store's settings (AliasKinds and OptionalAliasKinds) that
// it lacks. Objects are read WithConcurrency at once, each once, with all
// its missing kinds taken from that read: a blob from the store, anything else by building
// it, streamed. An object's identity hash is taken from the same read, and its aliases are
// recorded only if it matches: what was read is the object. An AliasLacker store picks the
// objects lacking a kind in one query: 1.6 s for a million objects, none lacking, against 8 s
// for a lookup an object; only those count towards Progress.
// An object of 1 GiB or more is hashed on from where a pass stopped before left it, if the
// store keeps Journals: canceled, it loses nothing hashed; killed, a minute at most.
func (a *Archive) Aliases(ctx context.Context) (AliasReport, error) {
	start := time.Now()
	kinds, err := a.wantedKinds(true)
	if err != nil {
		return AliasReport{}, err
	}
	if err := a.findReal(ctx); err != nil {
		return AliasReport{}, err
	}
	l, ok := a.store.(AliasLacker)
	if !ok {
		sizes := map[Hash]int64{}
		if err := a.store.Blobs(func(h Hash, size int64) error { sizes[h] = size; return nil }); err != nil {
			return AliasReport{}, err
		}
		if err := a.store.AllRecipes(func(r *Recipe) error { sizes[r.Target.ID] = r.Target.Size; return nil }); err != nil {
			return AliasReport{}, err
		}
		return a.aliasesAmong(ctx, start, sizes, nil, kinds)
	}
	sizes := map[Hash]int64{}
	err = l.Lacking(ctx, LackingQuery{Kinds: kinds, Synthetic: SyntheticNote, Real: RealNote}, func(h Hash, size int64) error {
		sizes[h] = size
		return nil
	})
	if err != nil {
		return AliasReport{}, err
	}
	for h, n := range sizes {
		if n < 0 { // a recipe's target
			if sizes[h], err = a.Size(h); err != nil {
				return AliasReport{}, err
			}
		}
	}
	prov, err := a.provisionalSizes(sizes)
	if err != nil {
		return AliasReport{}, err
	}
	return a.aliases(ctx, start, sizes, prov, nil, kinds)
}

// AliasLacker is a Store that finds the objects lacking alias kinds by query, not a lookup
// an object.
type AliasLacker interface {
	// Lacking calls fn for each object stored, a blob or a recipe's target, but synthetic
	// ones, that lacks some of q.Kinds, with its size: -1 for a recipe's target.
	Lacking(ctx context.Context, q LackingQuery, fn func(Hash, int64) error) error
	// Complete calls fn for each of hs that has every one of kinds.
	Complete(ctx context.Context, hs []Hash, kinds []DigestKind, fn func(Hash) error) error
}

// LackingQuery is what Lacking selects by: the kinds, and the notes naming synthetic objects
// (Synthetic, less Real).
type LackingQuery struct {
	Kinds           []DigestKind
	Synthetic, Real string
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
			if r.Meta != nil && len(r.Meta.Empty) > 0 {
				if empty := a.id.Sum(nil); !slices.Contains(stack, empty) {
					if ok, err := a.Exists(empty); err != nil {
						return AliasReport{}, err
					} else if ok {
						stack = append(stack, empty)
					}
				}
			}
		}
	}
	kinds, err := a.wantedKinds(false)
	if err != nil {
		return AliasReport{}, err
	}
	return a.aliasesAmong(ctx, time.Now(), sizes, known, kinds)
}

// AliasesOf computes kinds, whatever the store's settings, for the objects hs and no others:
// none of what their recipes build from. Kinds an object already has are not computed
// again, and it is not read if it has them all. Reads, checks and recording are as in
// Aliases, and known as in AliasesFrom. A kind that is the store's identity is no alias and
// is left out. An object not stored is an error; a synthetic one is skipped, counted in
// Skipped. An object with a provisional recipe is built through it, which proves it.
func (a *Archive) AliasesOf(ctx context.Context, hs []Hash, kinds []DigestKind, known map[Hash]io.ReaderAt) (AliasReport, error) {
	for _, k := range kinds {
		if !IsAliasKind(k) {
			return AliasReport{}, fmt.Errorf("reassemble: unknown alias kind %q", k)
		}
	}
	kinds = aliasKindsFor(a.id, slices.Compact(slices.Sorted(slices.Values(kinds))))
	var skipped int
	sizes := map[Hash]int64{}
	for _, h := range hs {
		if _, ok := sizes[h]; ok {
			continue
		}
		if syn, err := a.madeUp(h); err != nil {
			return AliasReport{}, err
		} else if syn {
			skipped++
			continue
		}
		var err error
		if sizes[h], err = a.Size(h); err != nil {
			return AliasReport{}, err
		}
	}
	if len(kinds) == 0 || len(sizes) == 0 {
		return AliasReport{Skipped: skipped}, nil
	}
	rep, err := a.aliasPass(ctx, "aliases", sizes, known, func(Hash) []DigestKind { return kinds })
	rep.Skipped = skipped
	return rep, err
}

type aliasResult struct {
	h                 Hash
	size              int64
	as                []Alias
	read              bool
	from              int64 // where hashing began, past what a checkpoint had
	stored            bool  // all that was hashed is what the store builds h from
	proven, disproven bool  // a provisional recipe for h, by this build
	released, trashed int64 // bytes of h that went with it (Proven)
	err               error
	ckpt              *aliasCheckpoint // removed once as are committed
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

// wantedKinds is the store's kinds, with optional, the optional ones too.
func (a *Archive) wantedKinds(optional bool) ([]DigestKind, error) {
	kinds, opt, err := a.aliasKinds()
	if optional {
		kinds = append(kinds, opt...)
	}
	return kinds, err
}

// aliasesAmong is aliases for those of sizes, any objects, that need it: the provisional
// ones, and those not synthetic that lack some of kinds.
func (a *Archive) aliasesAmong(ctx context.Context, start time.Time, sizes map[Hash]int64, known map[Hash]io.ReaderAt, kinds []DigestKind) (AliasReport, error) {
	prov, err := a.provisionalIn(sizes)
	if err != nil {
		return AliasReport{}, err
	}
	for h := range sizes {
		if syn, err := a.madeUp(h); err != nil {
			return AliasReport{}, err
		} else if syn {
			delete(sizes, h)
		}
	}
	if err := a.dropComplete(ctx, sizes, kinds); err != nil {
		return AliasReport{}, err
	}
	return a.aliases(ctx, start, sizes, prov, known, kinds)
}

// dropComplete deletes from sizes the objects that have every one of kinds.
func (a *Archive) dropComplete(ctx context.Context, sizes map[Hash]int64, kinds []DigestKind) error {
	if l, ok := a.store.(AliasLacker); ok {
		hs := make([]Hash, 0, len(sizes))
		for h := range sizes {
			hs = append(hs, h)
		}
		return l.Complete(ctx, hs, kinds, func(h Hash) error { delete(sizes, h); return nil })
	}
	for h := range sizes {
		if err := ctx.Err(); err != nil {
			return err
		}
		have, err := a.store.Aliases(h)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(kinds, func(k DigestKind) bool {
			return !slices.ContainsFunc(have, func(x Alias) bool { return x.Kind == k })
		}) {
			delete(sizes, h)
		}
	}
	return nil
}

// aliases takes sizes' objects' aliases, then proves prov's provisional recipes, synthetic
// ones included (with no aliases taken): last, so that builds of the rest read the bytes
// kept for them rather than building them too.
func (a *Archive) aliases(ctx context.Context, start time.Time, sizes, prov map[Hash]int64, known map[Hash]io.ReaderAt, kinds []DigestKind) (AliasReport, error) {
	syn, err := a.syntheticSet()
	if err != nil {
		return AliasReport{}, err
	}
	var rep AliasReport
	if len(kinds) > 0 && len(sizes) > 0 {
		if rep, err = a.aliasPass(ctx, "aliases", sizes, known, func(Hash) []DigestKind { return kinds }); err != nil {
			return rep, err
		}
	}
	if len(prov) > 0 {
		p, err := a.aliasPass(ctx, "proving", prov, nil, func(h Hash) []DigestKind {
			if syn[h] {
				return nil
			}
			return kinds
		})
		rep.Objects, rep.Bytes, rep.Added, rep.Failed = rep.Objects+p.Objects, rep.Bytes+p.Bytes, rep.Added+p.Added, rep.Failed+p.Failed
		rep.Proofs = p.Proofs
		if err != nil {
			rep.Elapsed = time.Since(start)
			return rep, err
		}
	}
	rep.Elapsed = time.Since(start)
	return rep, nil
}

// aliasPass reads sizes' objects, each for the kinds kindsOf gives, logging progress as verb.
// countKey holds a task counting the objects an alias pass settles: Prove's.
type countKey struct{}

func (a *Archive) aliasPass(ctx context.Context, verb string, sizes map[Hash]int64, known map[Hash]io.ReaderAt, kindsOf func(Hash) []DigestKind) (AliasReport, error) {
	start := time.Now()
	var rep AliasReport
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
		prog = newProgress(a, verb, ids, sizes)
		prog.countByTask()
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
				results <- a.aliasOne(ctx, h, sizes[h], kindsOf(h), known[h], nil, nil, prog)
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
		err := a.batch(func(a *Archive) error {
			for _, r := range pending {
				if err := a.store.AddAliases(r.h, r.size, r.as); err != nil {
					return err
				}
			}
			return nil
		})
		for _, r := range pending {
			r.ckpt.end(err != nil)
			if err == nil && r.stored && len(r.as) > 0 {
				a.observe(Aliased{ID: r.h, Size: r.size, Added: len(r.as), From: r.from, Time: time.Now()})
			}
		}
		pending = pending[:0]
		return err
	}
	counted, _ := ctx.Value(countKey{}).(*Task)
	for r := range results {
		counted.Add(1)
		rep.Proofs.add(r)
		switch {
		case r.err != nil && ctx.Err() != nil: // cut short, which says nothing of the object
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
			if len(pending) == aliasBatch || r.ckpt != nil { // too long hashed to risk waiting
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
// some kinds are optional. prog, if not nil, is told how far it is. Without a gate, a large
// object is hashed from where a pass stopped before left it (aliasCheckpoint), but for one
// with a provisional recipe, which only a whole build proves.
func (a *Archive) aliasOne(ctx context.Context, h Hash, size int64, kinds []DigestKind, known io.ReaderAt, gate *idleGate, drop *aliasDrop, prog *progress) (r aliasResult) {
	r = aliasResult{h: h, size: size}
	have, err := a.store.Aliases(h)
	if err != nil {
		r.err = err
		return r
	}
	missing := slices.DeleteFunc(slices.Clone(drop.keep(kinds)), func(k DigestKind) bool {
		return slices.ContainsFunc(have, func(x Alias) bool { return x.Kind == k })
	})
	// A provisional recipe is proven by this build, through it, not the bytes kept for it.
	prov, err := a.provisionalOf(h)
	if err != nil {
		r.err = err
		return r
	}
	if len(missing) == 0 && prov == nil {
		return r
	}
	want := Digests{h, size}
	var t *Task
	if size >= a.progressMin { // its bytes hashed, under the alias run or pool
		kind, name := "alias", h.String()
		if len(missing) == 0 {
			kind, name = "check", prov.Op
		}
		ctx, t = a.withTask(prog.under(ctx, h), kind, name, size)
		defer t.End()
		prog.track(h, t)
	}
	var ckpt *aliasCheckpoint
	if prov == nil && gate == nil {
		ckpt = a.openAliasCheckpoint(ctx, want, missing)
	}
	hashed := false
	defer func() {
		switch {
		case ckpt == nil:
		case r.read && r.err == nil:
			r.ckpt = ckpt
		default: // failed for good, its state is of no use
			ckpt.end(ctx.Err() != nil || !hashed)
		}
	}()
	// hash hashes what read writes, h's bytes from off, after what a checkpoint has. stored is
	// whether those are the store's.
	hash := func(stored bool, read func(w io.Writer, off int64) error) (d Digests, as []Alias, off int64, err error) {
		ah, w, done, err := a.newHasher(ctx, missing, size, gate, drop)
		if err != nil {
			return d, nil, 0, err
		}
		hashed = true
		off, r.stored = ckpt.resume(ah, stored)
		r.from = off
		t.startAt(off)
		if t != nil {
			w = &taskWriter{w: w, t: t}
		}
		err = read(ckpt.writer(w, ah), off)
		done()
		if err != nil && ctx.Err() != nil {
			ckpt.save(ah)
		}
		d, as = ah.Sum()
		return d, as, off, err
	}
	if known != nil && prov == nil {
		d, as, _, err := hash(false, func(w io.Writer, off int64) error {
			_, err := io.CopyBuffer(w, io.NewSectionReader(known, off, size-off), make([]byte, min(size, passBuffer)+1))
			return err
		})
		if err == nil && d == want {
			r.as, r.read = as, true
			return r
		}
		if cerr := ctx.Err(); cerr != nil {
			r.err = cerr
			return r
		}
		ckpt.restart() // known is not h, or the checkpoint was not of it
	}
	p := a.planner()
	p.noHeld, p.spare = gate != nil, true
	var n *node
	if prov != nil {
		n, err = p.planRecipe(prov)
	} else {
		n, err = p.plan(h)
	}
	stored := err == nil && !a.plansHeld(n)
	for again := err == nil; again; {
		var d Digests
		var off int64
		d, r.as, off, err = hash(stored, func(w io.Writer, off int64) error {
			from := func(ctx context.Context, w io.Writer) error {
				if off > 0 {
					return a.writeFrom(ctx, n, off, w)
				}
				_, err := a.exec(ctx, n, w, digestNone)
				return err
			}
			if prov != nil { // to be proven, so by no other
				return from(ctx, w)
			}
			return a.retrying(ctx, n, off, size-off, w, true, from)
		})
		if err == nil {
			err = built(n, d)
		}
		if err == nil && d != want {
			err = fmt.Errorf("built %d bytes, want %d", d.Size, size)
		}
		// Resumed, the checkpoint may be at fault, not the object.
		if again = err != nil && off > 0 && ctx.Err() == nil; again {
			a.logf("%s: aliases: hashing resumed at %d of %d bytes failed, starting over: %v", h, off, size, err)
			ckpt.restart()
		}
	}
	if prov != nil && ctx.Err() == nil && (err == nil || !a.inconclusive(ctx, prov, err)) {
		// Its aliases come from the bytes kept, if the build failed.
		proven := err == nil
		ev, serr := a.settle(prov, proven, err)
		if serr != nil {
			r.err = serr
			return r
		}
		if p, ok := ev.(Proven); ok {
			r.released, r.trashed = p.Released, p.Trashed
		}
		r.proven, r.disproven = proven, !proven
		if !proven {
			rr := a.aliasOne(ctx, h, size, kinds, known, gate, drop, prog)
			rr.disproven = true
			return rr
		}
		// Its blob kept all the same, that is what the store reads, and this did not.
		if _, serr := a.store.BlobSize(h); !errors.Is(serr, ErrNotFound) {
			r.stored = false
		}
	}
	r.read, r.err = err == nil, err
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
