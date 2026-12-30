package reassemble

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/W-Floyd/go-reassemble/internal/purge"
)

// destroyer is a Store that can destroy what it stores, which only this file may ask of it:
// every other deletion goes to trash.
type destroyer interface {
	// DestroyProven destroys h's bytes, once that is durable: they were kept only to prove
	// the recipe that has just built them, their source not the store's; or are a part's that
	// Join has proven so (destroyPart).
	DestroyProven(p purge.Permit, h Hash) error
	// DestroyTrash deletes the entries seqs of trash (Trashed.Seq) and returns those it did:
	// not any younger than older, or if that is nil than the retention, or not wholly in trash yet. What they take on disk is
	// freed by FlushTrash, after the batch it is called in commits.
	DestroyTrash(p purge.Permit, seqs []int64, older *time.Duration) (gone []int64, err error)
	FlushTrash(p purge.Permit) error
	// DestroyRefLog deletes RefLog's rows of refs that named olds, not any younger than older,
	// or if that is nil than the retention.
	DestroyRefLog(p purge.Permit, olds []Hash, older *time.Duration) (int, error)
	// TrashedInputs calls fn with the inputs of each recipe in trash, and the views there of
	// each object. fn does not write to the store.
	TrashedInputs(ctx context.Context, fn func(seq int64, of Hash, inputs []Hash) error) error
}

// proofOpener is a Store that can read a blob for a proof: by no cache.
type proofOpener interface {
	// OpenForProof is OpenBlob, and what tells Unchanged how the blob is stored, also with
	// ErrDamaged, for one that does not decode.
	OpenForProof(h Hash) (Blob, any, error)
	Unchanged(h Hash, as any) (bool, error)
}

// destroyProven is destroyer.DestroyProven, or for a store without it, TrashBlob; it reports
// whether the bytes are destroyed.
func (a *Archive) destroyProven(h Hash) (bool, error) {
	if d, ok := a.store.(destroyer); ok {
		return true, d.DestroyProven(purge.Grant(), h)
	}
	return false, a.store.TrashBlob(h, ReasonDecomposed)
}

// destroyPart destroys the blob h, a part of a joined file (JoinOptions.Destroy): only one that
// pr has rebuilt with it hidden. a holds the write lock, and pr stands.
func (pr *proof) destroyPart(a *Archive, h Hash) error {
	if !pr.proven[h] || !pr.st.gone[h] {
		return fmt.Errorf("reassemble: %s is not proven to build without its blob", h)
	}
	return a.store.(destroyer).DestroyProven(purge.Grant(), h)
}

// PurgeReport says what a purge destroyed, or with DryRun would.
type PurgeReport struct {
	Proven         int   // objects found to build without what went, or with Rebuild rebuilt first, or to be
	ProvenBytes    int64 // of them
	Blobs, Recipes int   // destroyed
	Freed          int64 // what all destroyed took on disk
	Refs           int   // moves and deletions of refs forgotten; not counted by DryRun
	// Waiting is what is past the retention but stays: something in use, or that can still be
	// restored, may need it.
	Waiting int
	// Failed are the objects that did not build, for which the purge stopped.
	Failed []PurgeFailure
}

// PurgeFailure is an object that does not build without trash. Restore it, and look into why.
type PurgeFailure struct {
	Object Hash
	Refs   []string // that reach it
	Err    error
}

// PurgeOptions chooses what Purge does.
type PurgeOptions struct {
	DryRun bool // report, rebuild nothing, destroy nothing
	// Rebuild has each reached object with something to purge rebuilt whole first, from what is on
	// disk and not in trash, by no cache, and checked to be itself. Without it, it is enough that
	// the index says it builds by proven recipes, its files there and of their sizes: only bytes
	// changed at rest, or an op that no longer does what it did, can make that wrong.
	Rebuild bool
	// Older has this purge destroy what has been in trash for at least so long, whatever the
	// store's Retention, which it goes by if nil. What refs named until they were moved or
	// deleted within the Retention must build without what goes all the same, if it is stored; if a
	// GC has put it in trash, it goes as the rest does.
	Older *time.Duration
}

// Purge destroys what has been in trash for longer than the store's Retention, or opts.Older, on proof that
// it is not needed. It is the only thing that does, and nothing calls it but its user. (What
// never was in trash, an ingest's bytes kept for a proof and a joined file's parts that its
// caller brought, the archive may destroy itself, once proven: see JoinOptions.)
//
// First everything a ref reaches, or reached within the retention if it is still stored, must build by the store's
// index, its files there, by no unproven recipe; if anything does not, nothing is destroyed. Then
// what of each reached object is in trash is destroyed, if that is still so, or with opts.Rebuild
// once it is rebuilt and all the rebuild read is still there. Last goes what nothing reaches: no ref,
// no work in progress, and nothing in trash that can still be restored.
//
// The first object that does not build stops it, with what it had destroyed before gone and
// all else as it was: the error, and Failed, say which. Cancelled, it stops between objects;
// run again, it goes on with the rest.
func (a *Archive) Purge(ctx context.Context, opts PurgeOptions) (PurgeReport, error) {
	var rep PurgeReport
	d, ok := a.store.(destroyer)
	if !ok {
		return rep, fmt.Errorf("reassemble: %T cannot purge", a.store)
	}
	ctx, t := a.countTask(ctx, "purge", "store", "", 0)
	defer t.End()
	if f, ok := a.store.(TrashFinder); ok && !opts.DryRun {
		if _, err := f.FindTrash(ctx); err != nil {
			return rep, err
		}
	}
	p := &purger{a: a, d: d, rep: &rep, dry: opts.DryRun, rebuild: opts.Rebuild, older: opts.Older, done: map[int64]bool{}}
	if err := p.read(ctx, a); err != nil {
		return rep, err
	}
	if len(p.expired) == 0 && !p.oldRefs {
		return rep, nil
	}
	reached, err := a.reached(ctx, p.live, nil, a.keptStored)
	if err != nil {
		return rep, err
	}
	if err := p.checkIndex(ctx, reached); err != nil {
		return rep, err
	}
	err = p.purgeReached(ctx, reached)
	if err == nil {
		err = p.purgeUnreached(ctx)
	}
	if !opts.DryRun {
		if cerr := a.sweepCopies(); err == nil {
			err = cerr
		}
		// What is committed is gone from trash, cancelled or not.
		if ferr := d.FlushTrash(purge.Grant()); err == nil {
			err = ferr
		}
	}
	return rep, err
}

type purger struct {
	a       *Archive
	d       destroyer
	rep     *PurgeReport
	dry     bool
	older   *time.Duration // PurgeOptions.Older
	rebuild bool
	done    map[int64]bool // destroyed, or in a dry run to be

	graph   *recipeGraph
	live    map[Hash][]Hash // each object's inputs and views
	trashed []trashedEdge
	expired []Trashed // in the order deleted
	kept    []Hash    // objects of what is not expired
	oldRefs bool      // the ref log has rows past the retention
}

// trashedEdge is what a deletion would give an object back to build from.
type trashedEdge struct {
	seq    int64
	of     Hash
	inputs []Hash
}

// read reads trash, and what every object is built from, through a.
func (p *purger) read(ctx context.Context, a *Archive) error {
	g, err := a.readGraph(ctx, false, nil)
	if err != nil {
		return err
	}
	p.graph, p.live, p.trashed, p.expired, p.kept, p.oldRefs = g, g.inputs, nil, nil, nil, false
	if err := a.store.ViewRows(func(v View) error {
		p.live[v.Of] = append(p.live[v.Of], v.ID)
		return nil
	}); err != nil {
		return err
	}
	if err := a.store.(destroyer).TrashedInputs(ctx, func(seq int64, of Hash, inputs []Hash) error {
		p.trashed = append(p.trashed, trashedEdge{seq, of, inputs})
		return nil
	}); err != nil {
		return err
	}
	if err := a.store.Trash(ctx, func(t Trashed) error {
		if p.old(t) {
			p.expired = append(p.expired, t)
		} else {
			p.kept = append(p.kept, t.Object)
		}
		return nil
	}); err != nil {
		return err
	}
	log, err := a.store.RefLog()
	p.oldRefs = slices.ContainsFunc(log, func(c RefChange) bool { return !c.Kept || !c.keeps(p.older) })
	return err
}

func (p *purger) old(t Trashed) bool {
	if p.older != nil {
		return t.Age >= *p.older
	}
	return t.Expired
}

// checkIndex checks that all of reached builds, as far as the index and files' sizes say.
func (p *purger) checkIndex(ctx context.Context, reached map[Hash]bool) error {
	_, t := p.a.countTask(ctx, "purge", "checking the index", "objects", int64(len(reached)))
	defer t.End()
	hs := make([]Hash, 0, len(reached))
	for h := range reached {
		hs = append(hs, h)
	}
	slices.SortFunc(hs, func(x, y Hash) int { return bytes.Compare(x[:], y[:]) })
	empty := p.a.id.Sum(nil)
	for range proofTries {
		at, _ := p.a.committed()
		c := &buildCheck{ctx: ctx}
		c.start()
		for _, h := range hs {
			c.want(h) // together, for the store to look them up so
		}
		var bad []Hash
		for _, h := range hs {
			ok, err := c.builds(p.a, h)
			if err != nil {
				return err
			}
			if t.Add(1); !ok && h != empty {
				bad = append(bad, h)
			}
		}
		if hs = bad; len(bad) == 0 {
			return nil
		}
		t.Add(int64(-len(bad)))
		if now, _ := p.a.committed(); now == at {
			break
		} // else what it read was of more than one moment
	}
	return p.fail(hs, errors.New("nothing stored builds it"))
}

// fail reports hs as what stopped the purge, with the refs that reach them.
func (p *purger) fail(hs []Hash, why error) error {
	names := map[Hash][]string{}
	refs, err := p.a.store.Refs()
	if err != nil {
		return errors.Join(why, err)
	}
	for name, h := range refs {
		names[h] = append(names[h], name)
	}
	log, err := p.a.store.RefLog()
	if err != nil {
		return errors.Join(why, err)
	}
	for _, c := range log {
		if c.Kept {
			names[c.Old] = append(names[c.Old], c.Name+" before "+c.At.UTC().Format(time.RFC3339))
		}
	}
	above := map[Hash][]Hash{}
	for h, in := range p.live {
		for _, i := range in {
			above[i] = append(above[i], h)
		}
	}
	for _, h := range hs {
		f := PurgeFailure{Object: h, Err: why}
		seen := map[Hash]bool{h: true}
		for stack := []Hash{h}; len(stack) > 0; {
			x := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			f.Refs = append(f.Refs, names[x]...)
			for _, u := range above[x] {
				if !seen[u] {
					seen[u] = true
					stack = append(stack, u)
				}
			}
		}
		slices.Sort(f.Refs)
		f.Refs = slices.Compact(f.Refs)
		p.rep.Failed = append(p.rep.Failed, f)
	}
	if len(hs) == 1 {
		return fmt.Errorf("reassemble: purge stopped: %s does not build without trash: %w", hs[0], why)
	}
	return fmt.Errorf("reassemble: purge stopped: %d objects do not build without trash", len(hs))
}

// flushAt is how many deletions wait for one FlushTrash, which waits for the disk.
const flushAt = 256

// purgeReached proves each object of reached with something to purge, and purges that.
func (p *purger) purgeReached(ctx context.Context, reached map[Hash]bool) error {
	of := map[Hash][]Trashed{}
	var hs []Hash
	var total int64
	for _, t := range p.expired {
		if !reached[t.Object] {
			continue
		}
		if of[t.Object] == nil {
			n, err := p.a.Size(t.Object)
			if errors.Is(err, ErrNotFound) && t.Object == p.a.id.Sum(nil) {
				continue // the empty file, listed but not stored
			} else if err != nil {
				return p.fail([]Hash{t.Object}, err)
			}
			total += n
			hs = append(hs, t.Object)
		}
		of[t.Object] = append(of[t.Object], t)
	}
	if p.dry {
		p.rep.Proven, p.rep.ProvenBytes = len(hs), total
		for _, h := range hs {
			p.count(of[h], nil)
		}
		return nil
	}
	if !p.rebuild {
		return p.purgeBuilt(ctx, hs, of, total)
	}
	_, t := p.a.countTask(ctx, "purge", "proving", "bytes", total)
	defer t.End()
	waiting := 0
	for _, h := range hs {
		gone, n, err := p.purgeObject(ctx, h, of[h], t)
		if err != nil {
			if ctx.Err() != nil {
				return err
			}
			return p.fail([]Hash{h}, err)
		}
		p.rep.Proven++
		p.rep.ProvenBytes += n
		p.count(of[h], gone)
		if waiting += len(gone); waiting >= flushAt {
			waiting = 0
			if err := p.d.FlushTrash(purge.Grant()); err != nil {
				return err
			}
		}
	}
	return nil
}

// purgeBuilt purges what is of each of hs, of total bytes, if by the index it builds.
func (p *purger) purgeBuilt(ctx context.Context, hs []Hash, of map[Hash][]Trashed, total int64) error {
	// builds is those of hs that do not.
	builds := func(a *Archive, c *buildCheck, hs []Hash) (bad []Hash, err error) {
		c.start()
		for _, h := range hs {
			c.want(h)
		}
		for _, h := range hs {
			if ok, err := c.builds(a, h); err != nil {
				return nil, err
			} else if !ok {
				bad = append(bad, h)
			}
		}
		return bad, nil
	}
	x := &aheadCheck{c: &buildCheck{ctx: ctx}}
	x.at, x.logged = p.a.committed()
	stale, err := builds(p.a, x.c, hs)
	if err != nil {
		return err
	}
	_, t := p.a.countTask(ctx, "purge", "destroying what is not needed", "objects", int64(len(hs)))
	defer t.End()
	for len(hs) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, entries := 0, []int64{}
		for n < len(hs) && len(entries) < unreachedAt {
			for _, e := range of[hs[n]] {
				entries = append(entries, e.Seq)
			}
			n++
		}
		var gone []int64
		var bad []Hash
		if err := p.a.batch(func(a *Archive) error {
			gone, bad = []int64{}, nil
			// First, for the write lock: what is found to build then does until the commit.
			if err := a.store.DropPins(a.now()); err != nil {
				return err
			}
			ok := len(stale) == 0
			if ok {
				var err error
				if ok, err = x.holds(a); err != nil {
					return err
				}
			}
			if !ok {
				var err error
				if bad, err = builds(a, &buildCheck{ctx: ctx}, hs[:n]); err != nil || len(bad) > 0 {
					return err
				}
			}
			got, err := a.store.(destroyer).DestroyTrash(purge.Grant(), entries, p.older)
			gone = append(gone, got...)
			return err
		}); err != nil {
			return err
		}
		if len(bad) > 0 {
			return p.fail(bad, errors.New("nothing stored builds it"))
		}
		for _, h := range hs[:n] {
			p.rep.Proven++
			p.count(of[h], gone)
		}
		t.Add(int64(n))
		hs = hs[n:]
		if err := p.d.FlushTrash(purge.Grant()); err != nil {
			return err
		}
	}
	p.rep.ProvenBytes = total
	return nil
}

// count adds to the report those of ts in gone, all of them if it is nil.
func (p *purger) count(ts []Trashed, gone []int64) {
	is := map[int64]bool{}
	for _, seq := range gone {
		is[seq] = true
	}
	for _, t := range ts {
		if gone != nil && !is[t.Seq] {
			continue
		}
		p.done[t.Seq] = true
		p.rep.Freed += t.Stored
		switch t.Kind {
		case TrashedBlob:
			p.rep.Blobs++
		case TrashedRecipe:
			p.rep.Recipes++
		}
	}
}

// proofTries is how often an object is rebuilt because what it was built from has since been
// replaced, by a pack beside the purge say.
const proofTries = 5

// purgeObject rebuilds h and destroys ts, its deletions, returning those destroyed.
func (p *purger) purgeObject(ctx context.Context, h Hash, ts []Trashed, t *Task) ([]int64, int64, error) {
	seqs := make([]int64, len(ts))
	for i, x := range ts {
		seqs[i] = x.Seq
	}
	failed := errors.New("what it is built from kept changing: purge when less is going on")
	for range proofTries {
		pr, err := p.a.proveStored(ctx, h, t)
		if err != nil {
			if at, ok := p.a.committed(); ctx.Err() == nil && ok && at != pr.at {
				failed = err
				t.Add(-pr.size)
				continue
			}
			return nil, 0, err
		}
		gone, stands := []int64{}, false
		if err := p.a.batch(func(a *Archive) error {
			// First, for the write lock: nothing the proof read goes before what it proved
			// unneeded has.
			err := a.store.DropPins(a.now())
			if err == nil {
				stands, err = pr.stands(a)
			}
			if err != nil || !stands {
				return err
			}
			gone, err = a.store.(destroyer).DestroyTrash(purge.Grant(), seqs, p.older)
			return err
		}); err != nil {
			return nil, 0, err
		}
		if stands {
			if gone == nil {
				gone = []int64{}
			}
			return gone, pr.size, nil
		}
		t.Add(-pr.size)
	}
	return nil, 0, failed
}

// unreachedAt is how many deletions of unreached objects are destroyed in one commit.
const unreachedAt = 1 << 14

// purgeUnreached destroys what is expired of objects that nothing reaches, through anything
// stored or in trash: no ref, pin or deletion that can still be undone.
func (p *purger) purgeUnreached(ctx context.Context) error {
	_, t := p.a.countTask(ctx, "purge", "destroying", "deletions", int64(len(p.expired)))
	defer t.End()
	stuck := map[int64]bool{}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var ts []Trashed
		var gone []int64
		more, refs := false, 0
		pass := func(a *Archive) error {
			more = false
			if !p.dry {
				if err := a.store.DropPins(a.now()); err != nil { // for the write lock, as GC
					return err
				}
				if !p.graph.current(a) {
					if err := p.read(ctx, a); err != nil {
						return err
					}
				}
			}
			reached, err := p.wanted(ctx, a)
			if err != nil {
				return err
			}
			left := map[Hash]bool{}
			p.rep.Waiting, ts = 0, nil
			for _, x := range p.expired {
				switch {
				case p.done[x.Seq]:
				case reached[x.Object] || stuck[x.Seq]:
					p.rep.Waiting++
					left[x.Object] = true
				case len(ts) == unreachedAt && !p.dry:
					more = true
				default:
					ts = append(ts, x)
				}
			}
			if p.dry {
				return nil
			}
			seqs := make([]int64, len(ts))
			for i, x := range ts {
				seqs[i] = x.Seq
			}
			if gone, err = a.store.(destroyer).DestroyTrash(purge.Grant(), seqs, p.older); err != nil {
				return err
			}
			if more {
				return nil
			}
			for _, h := range p.kept {
				left[h] = true
			}
			refs, err = p.forgetRefs(ctx, a, left)
			return err
		}
		if p.dry {
			err := pass(p.a)
			p.count(ts, nil)
			return err
		}
		if err := p.a.batch(pass); err != nil {
			return err
		}
		if gone == nil {
			gone = []int64{}
		}
		p.count(ts, gone)
		p.rep.Refs += refs
		t.Add(int64(len(ts)))
		for _, x := range ts { // files yet to move to trash
			if !p.done[x.Seq] {
				stuck[x.Seq] = true
				p.rep.Waiting++
			}
		}
		if !more {
			return nil
		}
		if err := p.d.FlushTrash(purge.Grant()); err != nil {
			return err
		}
	}
}

// wanted is what is reached from refs, those logged and kept, pins, and objects with
// deletions that can still be undone, through what is stored and what is in trash.
func (p *purger) wanted(ctx context.Context, a *Archive) (map[Hash]bool, error) {
	all := make(map[Hash][]Hash, len(p.live))
	for h, in := range p.live {
		all[h] = in
	}
	for _, e := range p.trashed {
		if !p.done[e.seq] {
			all[e.of] = append(slices.Clip(all[e.of]), e.inputs...)
		}
	}
	pinned, err := a.store.Pinned(a.now())
	if err != nil {
		return nil, err
	}
	return a.reached(ctx, all, append(pinned, p.kept...), func(c RefChange) (bool, error) {
		if c.Kept && !c.keeps(p.older) {
			return a.Exists(c.Old)
		}
		return c.Kept, nil
	})
}

// keptStored is whether what c moved from is within the retention and stored: not in trash since a
// GC that went by less than the retention, or purged after that.
func (a *Archive) keptStored(c RefChange) (bool, error) {
	if !c.Kept {
		return false, nil
	}
	return a.Exists(c.Old)
}

// forgetRefs deletes the ref log's rows past the retention, but those of an object in left,
// or stored and yet to be collected: restore finds an object by a name it had. Within it, those
// past p.older of an object that is gone.
func (p *purger) forgetRefs(ctx context.Context, a *Archive, left map[Hash]bool) (int, error) {
	if !p.oldRefs {
		return 0, nil
	}
	log, err := a.store.RefLog()
	if err != nil {
		return 0, err
	}
	reached, err := a.reached(ctx, p.live, nil, a.keptStored)
	if err != nil {
		return 0, err
	}
	var olds, gone []Hash
	for _, c := range log {
		if left[c.Old] {
			continue
		}
		if c.Kept {
			if c.keeps(p.older) || c.Old == p.a.id.Sum(nil) || slices.Contains(gone, c.Old) { // the empty file is never stored
				continue
			}
			if ok, err := a.Exists(c.Old); err != nil {
				return 0, err
			} else if !ok {
				gone = append(gone, c.Old)
			}
			continue
		}
		if slices.Contains(olds, c.Old) {
			continue
		}
		if !reached[c.Old] {
			if ok, err := a.Exists(c.Old); err != nil {
				return 0, err
			} else if ok {
				continue
			}
		}
		olds = append(olds, c.Old)
	}
	n := 0
	if len(olds) > 0 {
		if n, err = a.store.(destroyer).DestroyRefLog(purge.Grant(), olds, nil); err != nil {
			return 0, err
		}
	}
	if len(gone) > 0 {
		more, err := a.store.(destroyer).DestroyRefLog(purge.Grant(), gone, p.older)
		if err != nil {
			return 0, err
		}
		n += more
	}
	return n, nil
}

// proof is what a rebuild read.
type proof struct {
	size    int64
	st      *proofStore
	at      Generation
	atKnown bool
	proven  map[Hash]bool
}

// proveStored rebuilds h from what is stored and checks it is h, reading each blob from disk,
// and nothing an archive has cached, and taking no provisional recipe. t counts the bytes.
func (a *Archive) proveStored(ctx context.Context, h Hash, t *Task) (*proof, error) {
	// An archive each: one keeps what it builds for a while, whatever its caches' bounds.
	return a.proveWithout(ctx, []Hash{h}, nil, nil, 0, t)
}

// proveWithout is proveStored of each of hs, by one archive, which may keep up to keep bytes of
// what it builds for the next: as if the blobs of gone, and the recipes dropped, by ID, were
// deleted.
func (a *Archive) proveWithout(ctx context.Context, hs []Hash, gone, dropped map[Hash]bool, keep int64, t *Task) (*proof, error) {
	pr := &proof{proven: map[Hash]bool{}, st: &proofStore{Store: a.store, gone: gone, dropped: dropped, opened: map[Hash]any{}, recipes: map[Hash][]*Recipe{}, prov: map[Hash]Hash{}}}
	pr.at, pr.atKnown = a.committed()
	notes, err := a.store.Note(provisionalNote)
	if err != nil {
		return pr, err
	}
	for _, v := range notes {
		var th, rh Hash
		if len(v) != 4*len(th)+1 {
			return pr, fmt.Errorf("reassemble: provisional note %q", v)
		}
		if th, err = ParseHash(v[:2*len(th)]); err == nil {
			rh, err = ParseHash(v[2*len(th)+1:])
		}
		if err != nil {
			return pr, err
		}
		pr.st.prov[th] = rh
	}
	b := New(pr.st, a.reg, WithRangeCache(0), WithBuildCache(keep), WithPlanCache(0), WithIngestProofs(false), WithLogger(a.log), WithConcurrency(a.jobs), WithMaxDepth(a.maxDepth))
	defer func() { errors.Join(b.ReleasePins(), b.Close()) }()
	w := &taskWriter{w: io.Discard, t: t}
	for _, h := range hs {
		if err := func() error {
			n, err := b.plannerFor(ctx).plan(h)
			if err != nil {
				return err
			}
			release, err := b.pinRead(h)
			if err != nil {
				return err
			}
			defer release()
			dg, err := b.runPlanned(ctx, n, w) // which checks it is h
			pr.size += dg.Size
			return err
		}(); err != nil {
			if len(hs) > 1 {
				err = fmt.Errorf("%s: %w", h, err)
			}
			return pr, err
		}
		pr.proven[h] = true
	}
	return pr, nil
}

// stands reports whether all the proof read is stored still, as it was. a holds the write lock.
func (pr *proof) stands(a *Archive) (bool, error) {
	pr.st.mu.Lock()
	defer pr.st.mu.Unlock()
	if o, ok := a.store.(proofOpener); ok {
		for h, as := range pr.st.opened {
			if same, err := o.Unchanged(h, as); err != nil || !same {
				return false, err
			}
		}
	}
	if at, ok := a.committed(); ok && pr.atKnown && at == pr.at {
		return true, nil
	}
	for h := range pr.st.opened {
		if ok, err := a.storedBlob(h); err != nil || !ok {
			return false, err
		}
	}
	for h, rs := range pr.st.recipes {
		now, err := a.store.Recipes(h)
		if err != nil {
			return false, err
		}
		for _, r := range rs {
			id, err := r.ID()
			if err != nil {
				return false, err
			}
			if !slices.ContainsFunc(now, func(x *Recipe) bool {
				if x == r {
					return true
				}
				xid, err := x.ID()
				return err == nil && xid == id
			}) {
				return false, nil
			}
		}
	}
	return true, nil
}

// proofStore is the store as a proof reads it, noting what it does.
type proofStore struct {
	Store
	prov    map[Hash]Hash // provisional recipes, which prove nothing
	gone    map[Hash]bool // blobs it hides
	dropped map[Hash]bool // recipes, by ID, too
	mu      sync.Mutex
	opened  map[Hash]any       // as proofOpener's
	recipes map[Hash][]*Recipe // that plans chose from
}

func (s *proofStore) Note(ns string) ([]string, error) {
	if ns == provisionalNote { // none is there to be planned or settled
		return nil, nil
	}
	return s.Store.Note(ns)
}

func (s *proofStore) BlobSize(h Hash) (int64, error) {
	if s.gone[h] {
		return 0, fmt.Errorf("%w: blob %s", ErrNotFound, h)
	}
	return s.Store.BlobSize(h)
}

func (s *proofStore) OpenBlob(h Hash) (b Blob, err error) {
	if s.gone[h] {
		return nil, fmt.Errorf("%w: blob %s", ErrNotFound, h)
	}
	var as any
	if o, ok := s.Store.(proofOpener); ok {
		b, as, err = o.OpenForProof(h)
	} else {
		b, err = s.Store.OpenBlob(h)
	}
	if err == nil {
		s.mu.Lock()
		if _, ok := s.opened[h]; !ok {
			s.opened[h] = as
		}
		s.mu.Unlock()
	}
	return b, err
}

func (s *proofStore) seen(h Hash, rs []*Recipe) ([]*Recipe, error) {
	if id, ok := s.prov[h]; ok || len(s.dropped) > 0 {
		var out []*Recipe
		for _, r := range rs {
			rid, err := r.ID()
			if err != nil {
				return nil, err
			}
			if !(ok && rid == id) && !s.dropped[rid] {
				out = append(out, r)
			}
		}
		rs = out
	}
	if len(rs) > 0 {
		s.mu.Lock()
		s.recipes[h] = rs
		s.mu.Unlock()
	}
	return rs, nil
}

func (s *proofStore) Recipes(h Hash) ([]*Recipe, error) {
	rs, err := s.Store.Recipes(h)
	if err != nil {
		return nil, err
	}
	return s.seen(h, rs)
}

func (s *proofStore) LookupForPlan(hs []Hash) (map[Hash]int64, map[Hash][]*Recipe, error) {
	if pl, ok := s.Store.(PlanLookup); ok {
		sizes, recipes, err := pl.LookupForPlan(hs)
		if err != nil {
			return nil, nil, err
		}
		for h := range s.gone {
			delete(sizes, h)
		}
		for h, rs := range recipes {
			if recipes[h], err = s.seen(h, rs); err != nil {
				return nil, nil, err
			}
		}
		return sizes, recipes, nil
	}
	sizes, recipes := map[Hash]int64{}, map[Hash][]*Recipe{}
	for _, h := range hs {
		n, err := s.BlobSize(h)
		if err == nil {
			sizes[h] = n
		} else if !errors.Is(err, ErrNotFound) {
			return nil, nil, err
		}
		if recipes[h], err = s.Recipes(h); err != nil {
			return nil, nil, err
		}
	}
	return sizes, recipes, nil
}
