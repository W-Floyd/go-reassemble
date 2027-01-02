package reassemble

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"
)

// RescanReport says what a rescan changed.
type RescanReport struct {
	Relisted          int // containers whose recipes list files they did not (Relist)
	Tried, Decomposed int
	Skipped           int // objects every analyzer had already left opaque
	// Joined are files joined from the parts they were stored cut into, and decomposed, or
	// from another file's members (Concatenator).
	Joined  int
	Revised int   // decomposed objects a newer analyzer version gave a recipe
	Trashed int64 // bytes of blobs moved to trash because a recipe now builds them
	// Selected objects of SelectedBytes in all are those RedoWith offers (or would).
	Selected      int
	SelectedBytes int64
	// Dropped are objects RedoWith, with Drop, kept as blobs, recipes their analyzer now
	// refuses removed (or would be, in a dry run): Undone lists them.
	Dropped int
	Undone  []Hash
	// Unsettled are objects, of those with HeadOnly, that only a full read could settle.
	Unsettled int
	// Guessed are objects, with Better, whose recipe is a guess nothing better is known for.
	Guessed []Hash
	// Better are the objects Better selected.
	Better []Hash
	// Unbuildable are the objects passed over because they do not build (Archive.Unbuildable).
	Unbuildable []Hash
}

// passOver records in rep, under mu, that h does not build, if that is what err says: one
// object lost is no reason to leave the rest.
func (a *Archive) passOver(rep *RescanReport, mu *sync.Mutex, h Hash, err error) bool {
	var u *UnbuildableError
	if !errors.As(err, &u) {
		return false
	}
	a.logf("%s: passed over: %v", h, err)
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(rep.Unbuildable, h) {
		rep.Unbuildable = append(rep.Unbuildable, h)
	}
	return true
}

// ifLost is err, of reading h, or an UnbuildableError if what was not found is h's: its blob
// is damaged (BlobChecker), and nothing else builds it.
func (a *Archive) ifLost(ctx context.Context, h Hash, err error) error {
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	if ok, berr := a.buildsNow(ctx, h); berr != nil || ok {
		return cmp.Or(berr, err)
	}
	return &UnbuildableError{h, []string{err.Error()}}
}

// readAgain is ifLost of read, which reads h, done once more if h builds after all: another
// object of the rescan has brought back what was not found.
func (a *Archive) readAgain(ctx context.Context, h Hash, read func() error) error {
	err := a.ifLost(ctx, h, read())
	if errors.Is(err, ErrNotFound) {
		err = a.ifLost(ctx, h, read())
	}
	return err
}

// Rescan offers stored objects to the analyzers again. It first does what Relist does, so a
// container whose recipe only lists too little is not built and analyzed for it. It opens
// every blob, largest first, so objects stored before an analyzer existed are decomposed; a
// blob whose new recipe verifies is deleted, unless WithKeepBlobs, or chunked deltas would then
// build it whole for each window they read: that one goes once they are decomposed too. It then
// builds and re-analyzes decomposed objects whose recipe came from an older version of an
// analyzer that still accepts them, and blobs pack replaced with deltas, adding the new recipe beside the
// old. A container it decomposes has its Overlayer's spans joined as Ingest joins them. Last, it
// joins the members of files decomposed before that was done (Concatenator), and files stored cut
// into numbered parts, where a Joinable analyzer is sure of them. Each object gets the hint its container recorded for it. Nothing is opened again
// until an analyzer that has not tried it is registered, its version rises, or a
// Fingerprinter's fingerprint (a KindFingerprinter's, for its kind) changes. One that did
// anything ends by planning again, for Untried to know whether it left something to do.
func (a *Archive) Rescan(ctx context.Context) (RescanReport, error) {
	defer a.writing()()
	ans := a.analyzers()
	news, newsOK, err := a.news()
	if err != nil {
		return RescanReport{}, err
	}
	gen, genOK := a.generation()
	if rep, lost, ok := a.settled.matches(gen, genOK, news, ans); ok {
		if err := a.noteRescanned(ans); err != nil || !newsOK {
			return rep, err
		}
		return rep, a.noteSettled(ans, news, lost, gen, genOK)
	}
	plan, err := a.planRescan(ctx, ans)
	if err != nil {
		return RescanReport{}, err
	}
	var rep RescanReport
	rep.Relisted = plan.relisted
	rep.Skipped = plan.skipped
	if err := a.rescanBlobs(ctx, ans, plan.blobs, plan.hints, &rep, false); err != nil {
		return rep, err
	}
	rep.Skipped += plan.jobsSkipped
	if err := a.rescanBuilt(ctx, plan.jobs, plan.prov, plan.tgt, plan.hints, &rep, false); err != nil {
		return rep, err
	}
	if err := a.freeWindowed(ctx, &rep); err != nil {
		return rep, err
	}
	l := left{news: news}
	if l.news, _, err = a.news(); err != nil {
		return rep, err
	}
	if err := a.rescanMembers(ctx, ans, plan.members, plan.hints, &rep, false); err != nil {
		return rep, err
	}
	if l.parts, err = a.joinParts(ctx, ans, &rep); err != nil {
		return rep, err
	}
	if err := a.noteRescanned(ans); err != nil {
		return rep, err
	}
	l.lost, l.members = rep.Unbuildable, rep.Joined == 0
	if len(plan.blobs)+len(plan.jobs)+rep.Joined+rep.Relisted > 0 {
		return rep, a.settleRescan(ctx, ans, l)
	}
	// Nothing done: the next pass finds the same.
	lost := len(l.lost)+len(l.parts) > 0
	a.settled.set(gen, genOK, news, ans, plan.kinds, rep, lost)
	if !newsOK {
		return rep, nil
	}
	return rep, a.noteSettled(ans, news, lost, gen, genOK)
}

// rescannedNote is the store note of the analyzers the last whole Rescan began with, hashed.
const rescannedNote = "reassemble.rescanned"

// RescanOwed reports whether the analyzers, their versions or fingerprints are not those the
// last Rescan to finish began with, or none has: Rescan may then find something to do. It
// does not say whether objects were since stored that no analyzer was offered (imported, or
// ingested at less effort): Untried does.
func (a *Archive) RescanOwed() (bool, error) {
	noted, err := a.root.Note(rescannedNote)
	return err == nil && !slices.Contains(noted, a.analyzers().hash()), err
}

func (a *Archive) noteRescanned(ans analyzers) error {
	return a.replaceNote(rescannedNote, ans.hash(), func(string) bool { return true })
}

// hash is of all that could have an analyzer try an object again.
func (ans analyzers) hash() string {
	var keys []string
	for i, an := range ans.list {
		keys = append(keys, ans.keys[i]+consultedSep+ans.asks[i])
		if f, ok := an.(FingerprintedKinds); ok {
			for _, k := range f.FingerprintedKinds() {
				keys = append(keys, ans.key(i, k))
			}
		}
	}
	slices.Sort(keys) // the order they are tried in re-tries nothing
	return consultedHash(keys)
}

// rescanPlan is what Rescan does: blobs to decompose and decomposed objects to revise.
type rescanPlan struct {
	hints                *hintSet
	prov                 map[Hash]map[string]int
	tgt                  map[Hash]Target
	blobs                []rescanItem
	jobs                 []rescanJob
	members              []Target // decomposed, their members not yet joined
	skipped, jobsSkipped int
	relisted             int
	kinds                []string // the hints' kinds, which kind fingerprints depend on
}

// planRescan reads what every recipe says, then the refs, the blobs and what each object was
// tried by, then what is left to do, each a task: "plan" "recipes", counted in recipes, "plan"
// "tried", in rows of tried keys, and "plan" "objects".
func (a *Archive) planRescan(ctx context.Context, ans analyzers) (*rescanPlan, error) {
	_, t := a.countTask(ctx, "plan", "recipes", "recipes", 0)
	defer func() { t.End() }() // whichever is current; a second End does nothing
	p := &rescanPlan{hints: newHintSet(), prov: map[Hash]map[string]int{}, tgt: map[Hash]Target{}}
	// prov maps a decomposed object to the highest version of each analyzer that gave it a
	// recipe, so a newer version registered now can be offered it. tgt carries the full
	// digests to re-open it by.
	built := map[Hash]bool{}
	rls := a.relisters(ans)
	relist := map[Hash]bool{}
	note := func(r *RecipeSummary) error {
		built[r.Target.ID] = true
		noteRecipe(r.Target, r.Meta, p.prov, p.tgt)
		if rls.of(r.Meta) != nil {
			relist[r.Target.ID] = true
		}
		if concatenatorOf(ans, r.Meta) != nil {
			p.members = append(p.members, r.Target)
		}
		for _, e := range r.Meta.entries() {
			if ref := r.Refs[e.Input]; ref != nil {
				p.hints.add(ref.ID, Hint{Path: e.Path, Kind: e.Kind, Group: containerGroup(r.Target.ID)})
			}
		}
		t.Add(1)
		return nil
	}
	if err := a.eachSummary(ctx, func(n int64) { t.Set(0, n) }, note); err != nil {
		return nil, err
	}
	t.End()
	if len(relist) > 0 {
		rep, done, err := a.relist(ctx, rls, slices.Collect(maps.Keys(relist)))
		if err != nil {
			return nil, err
		}
		rls.relisted(done, p.prov)
		p.relisted = rep.Listed
	}
	_, t = a.countTask(ctx, "plan", "tried", "rows", 0)
	refs, err := a.store.Refs()
	if err != nil {
		return nil, err
	}
	for _, h := range refs {
		p.hints.file(h)
	}
	p.kinds = p.hints.kinds()
	var blobs []rescanItem
	if err := a.store.Blobs(func(h Hash, size int64) error {
		if !built[h] { // else kept on purpose beside a recipe
			blobs = append(blobs, rescanItem{h: h, size: size})
		}
		return nil
	}); err != nil {
		return nil, err
	}
	slices.SortFunc(blobs, func(x, y rescanItem) int { return cmp.Compare(y.size, x.size) })
	// Read after the blobs, not beside the recipes: an object forgotten and ingested again
	// between would be skipped by the keys it had before.
	tried, err := a.triedOf(ctx, t)
	if err != nil {
		return nil, err
	}
	if p.members, err = unjoined(p.members, tried); err != nil {
		return nil, err
	}
	t.End()
	_, t = a.countTask(ctx, "plan", "objects", "objects", int64(len(blobs)+len(p.tgt)))
	for _, b := range blobs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t.Add(1)
		if b.hints, err = blobOpen(ans, b.h, p.hints, tried); err != nil {
			return nil, err
		}
		if len(b.hints) == 0 {
			p.skipped++
			continue
		}
		p.blobs = append(p.blobs, b)
	}
	p.jobs, p.jobsSkipped, err = a.builtJobs(ans, p.prov, p.tgt, p.hints, tried, t)
	return p, err
}

// RescanOf does for hs, and what decomposing them yields, what Rescan would, and nothing
// for any other object: a blob not tried by every analyzer that applies is offered to them,
// with the hint its container recorded, and deleted once a recipe verifies (unless
// WithKeepBlobs); a decomposed object whose recipe an older analyzer version gave, or a blob
// pack replaced, is revised. An object with nothing left to do, or synthetic, is Skipped;
// one not stored is an error. Each object is a top task, named by its path where its
// container recorded one. It runs beside a Rescan on another Archive of the store: one that
// finds an object the other is decomposing waits for it, and skips it if it was.
func (a *Archive) RescanOf(ctx context.Context, hs []Hash) (RescanReport, error) {
	defer a.writing()()
	ans := a.analyzers()
	hints := newHintSet()
	prov := map[Hash]map[string]int{}
	tgt := map[Hash]Target{}
	var rep RescanReport
	var blobs []rescanItem
	var built, relist []Hash
	var members []Target
	rls := a.relisters(ans)
	seen := map[Hash]bool{}
	for _, h := range hs {
		if seen[h] {
			continue
		}
		seen[h] = true
		if syn, err := a.madeUp(h); err != nil {
			return rep, err
		} else if syn {
			rep.Skipped++
			continue
		}
		if err := a.addHints(hints, h); err != nil {
			return rep, err
		}
		rs, err := a.store.Recipes(h)
		if err != nil {
			return rep, err
		}
		size, berr := a.store.BlobSize(h)
		switch {
		case berr != nil && !errors.Is(berr, ErrNotFound):
			return rep, berr
		case berr != nil && len(rs) == 0:
			return rep, fmt.Errorf("%w: %s", ErrNotFound, h)
		case len(rs) == 0:
			open, err := blobOpen(ans, h, hints, a.store.Tried)
			if err != nil {
				return rep, err
			}
			if len(open) == 0 {
				rep.Skipped++
				continue
			}
			blobs = append(blobs, rescanItem{h, size, open})
			continue
		}
		for _, r := range rs {
			noteRecipe(r.Target, r.Meta, prov, tgt)
			if concatenatorOf(ans, r.Meta) != nil {
				members = append(members, r.Target)
			}
		}
		if slices.ContainsFunc(rs, func(r *Recipe) bool { return rls.of(r.Meta) != nil }) {
			relist = append(relist, h)
		}
		built = append(built, h)
	}
	lr, done, err := a.relist(ctx, rls, relist)
	if err != nil {
		return rep, err
	}
	rls.relisted(done, prov)
	rep.Relisted = lr.Listed
	slices.SortFunc(blobs, func(x, y rescanItem) int { return cmp.Compare(y.size, x.size) })
	if err := a.rescanBlobs(ctx, ans, blobs, hints, &rep, true); err != nil {
		return rep, err
	}
	jobs, skipped, err := a.builtJobs(ans, prov, tgt, hints, a.store.Tried, nil)
	if err != nil {
		return rep, err
	}
	if members, err = unjoined(members, a.store.Tried); err != nil {
		return rep, err
	}
	// Decomposed and up to date: builtJobs counts only packed ones it skips.
	rep.Skipped += skipped
	for _, h := range built {
		if slices.ContainsFunc(members, func(t Target) bool { return t.ID == h }) {
			continue
		}
		if _, ok := tgt[h]; !ok || !slices.ContainsFunc(jobs, func(j rescanJob) bool { return j.h == h }) && prov[h] != nil {
			rep.Skipped++
		}
	}
	if err := a.rescanBuilt(ctx, jobs, prov, tgt, hints, &rep, true); err != nil {
		return rep, err
	}
	if err := a.freeWindowed(ctx, &rep); err != nil {
		return rep, err
	}
	return rep, a.rescanMembers(ctx, ans, members, hints, &rep, true)
}

// unjoined is those of ts, each once, whose members are not yet joined or known not to be,
// largest first.
func unjoined(ts []Target, triedOf func(Hash, string) ([]string, error)) ([]Target, error) {
	slices.SortFunc(ts, func(x, y Target) int {
		return cmp.Or(cmp.Compare(y.Size, x.Size), bytes.Compare(x.ID[:], y.ID[:]))
	})
	ts = slices.CompactFunc(ts, func(x, y Target) bool { return x.ID == y.ID })
	var err error
	ts = slices.DeleteFunc(ts, func(t Target) bool {
		tried, terr := triedOf(t.ID, triedMembers)
		err = cmp.Or(err, terr)
		return slices.Contains(tried, membersBy)
	})
	return ts, err
}

// rescanMembers joins the members of each of ts (joinMembers) by its recipe: it is not built,
// nor analyzed again.
func (a *Archive) rescanMembers(ctx context.Context, ans analyzers, ts []Target, hints *hintSet, rep *RescanReport, objTasks bool) error {
	var mu sync.Mutex
	sizes := map[Hash]int64{}
	for _, t := range ts {
		sizes[t.ID] = t.Size
	}
	told := rep.joining(&mu)
	return concurrently(ctx, a, "joining", ts, func(t Target) Hash { return t.ID }, sizes, hints.kind, func(a *Archive, tg Target, prog *progress, pool *idlePool) error {
		claimed := claimObject(a, tg.ID)
		defer claimed.release()
		octx, t := a.withTask(objParent(ctx, prog, objTasks, tg.ID), "object", hints.name(tg.ID), tg.Size)
		defer t.End()
		prog.track(tg.ID, t)
		rs, err := a.store.Recipes(tg.ID)
		if err != nil {
			return err
		}
		rec := ListedRecipe(rs)
		if rec == nil {
			return nil
		}
		c := concatenatorOf(ans, rec.Meta)
		if c == nil {
			return nil
		}
		s := a.newSession(ans)
		s.idle, s.retries, s.joined = pool, true, told
		defer a.letSpansGo(s, nil)
		joined, freed, err := a.joinMembers(octx, c, rec, Hint{Path: hints.name(tg.ID)}, 1, s, &ancestors{h: tg.ID, size: tg.Size})
		mu.Lock()
		rep.Trashed += freed
		if joined {
			rep.Joined++
		}
		mu.Unlock()
		if err == nil {
			err = a.openSpans(octx, s)
		}
		if a.passOver(rep, &mu, tg.ID, err) {
			return nil
		}
		return err
	})
}

// noteRecipe records what r says for Rescan: the highest version of each analyzer that gave
// its object a recipe (prov), and the digests to re-open an object a recipe came from an
// analyzer or pack for (tgt).
func noteRecipe(target Target, meta *Meta, prov map[Hash]map[string]int, tgt map[Hash]Target) {
	if meta == nil {
		return
	}
	switch meta.Analyzer {
	case metaDelta, metaChunks, metaJoin, metaPart:
		// No analyzer's: a blob pack replaced, or a joined file or a part of one, opaque to
		// those that tried it.
		tgt[target.ID] = target
	}
	if id, err := ParseOpID(meta.Analyzer); err == nil {
		h := target.ID
		if prov[h] == nil {
			prov[h] = map[string]int{}
			tgt[h] = target
		}
		if id.Version > prov[h][id.Name] {
			prov[h][id.Name] = id.Version
		}
	}
}

// entries are m's entries, none for a nil m.
func (m *Meta) entries() []Entry {
	if m == nil {
		return nil
	}
	return m.Entries
}

// memberPath is a path h has in a container, "" if none is known. The index gives it without
// decoding a container's recipe, tens of MB of JSON for a tree of 100,000 files: pack did that
// for each delta stored, holding the write lock.
func (a *Archive) memberPath(h Hash) string {
	mi, ok := a.store.(MemberIndex)
	if !ok {
		if ls, _ := a.listedAs(h); len(ls) > 0 {
			return ls[0].Path
		}
		return ""
	}
	ms, err := mi.MembershipsOf(h)
	if err != nil || len(ms) == 0 {
		return ""
	}
	return ms[0].Path
}

// blobOpen is those of blob h's hints, h having no recipe, under whose kind an analyzer of
// ans is left to try it.
func blobOpen(ans analyzers, h Hash, hints *hintSet, triedOf func(Hash, string) ([]string, error)) ([]Hint, error) {
	return deleteHints(hints.all(h), func(hint Hint) (bool, error) {
		tried, err := triedOf(h, hint.Kind)
		return slices.Contains(tried, TriedRaw) || !ans.open(tried, hint.Kind), err
	})
}

func deleteHints(hs []Hint, del func(Hint) (bool, error)) ([]Hint, error) {
	var err error
	hs = slices.DeleteFunc(hs, func(h Hint) bool {
		d, derr := del(h)
		err = cmp.Or(err, derr)
		return d
	})
	return hs, err
}

// objParent is the context an object's task starts under: ctx, so each is a top task of its
// own with objTasks, else the pass's task. Either way the pass credits the object from its
// task's tree.
func objParent(ctx context.Context, prog *progress, objTasks bool, h Hash) context.Context {
	if objTasks {
		return ctx
	}
	return prog.under(ctx, h)
}

type rescanItem struct {
	h     Hash
	size  int64
	hints []Hint // to try it under, until one decomposes it
}

// joining counts the files joined as their container is decomposed, each once however many hold it.
func (rep *RescanReport) joining(mu *sync.Mutex) func(Hash) {
	seen := map[Hash]bool{}
	return func(h Hash) {
		mu.Lock()
		defer mu.Unlock()
		if !seen[h] {
			seen[h] = true
			rep.Joined++
		}
	}
}

// rescanBlobs decomposes todo's blobs, deleting each a recipe now builds (unless
// WithKeepBlobs). With objTasks, each is a top task of its own, else one under the pass's.
func (a *Archive) rescanBlobs(ctx context.Context, ans analyzers, todo []rescanItem, hints *hintSet, rep *RescanReport, objTasks bool) error {
	var mu sync.Mutex
	sizes := map[Hash]int64{}
	for _, b := range todo {
		sizes[b.h] = b.size
	}
	joined := rep.joining(&mu)
	return concurrently(ctx, a, "rescanning", todo, func(b rescanItem) Hash { return b.h }, sizes, hints.kind, func(a *Archive, b rescanItem, prog *progress, pool *idlePool) error {
		claimed := claimObject(a, b.h)
		defer claimed.release()
		if rs, err := a.store.Recipes(b.h); err != nil {
			return err
		} else if len(rs) > 0 { // decomposed earlier in this rescan, inside another, or by another rescan
			mu.Lock()
			rep.Skipped++
			mu.Unlock()
			return nil
		}
		octx, t := a.withTask(objParent(ctx, prog, objTasks, b.h), "object", hints.name(b.h), b.size)
		defer t.End()
		prog.track(b.h, t)
		ok := false
		for _, hint := range b.hints {
			gone := false // no longer a blob
			err := a.readAgain(ctx, b.h, func() (err error) {
				s := a.newSession(ans)
				s.idle, s.barred = pool, setOf(b.h)
				s.retries, s.joined = true, joined
				defer a.letSpansGo(s, nil)
				if ok, err = a.rescanBlob(octx, b.h, hint, s, prog); err == nil {
					err = a.openSpans(octx, s)
				}
				if errors.Is(err, ErrNotFound) {
					if _, berr := a.store.BlobSize(b.h); errors.Is(berr, ErrNotFound) {
						gone = true
						return nil
					}
				}
				return err
			})
			if gone {
				mu.Lock()
				rep.Skipped++
				mu.Unlock()
				return nil
			}
			if a.passOver(rep, &mu, b.h, err) {
				return nil
			} else if err != nil {
				return err
			} else if ok {
				break
			}
		}
		prog.mix.outcome(b.h, ok)
		mu.Lock()
		defer mu.Unlock()
		rep.Tried++
		if !ok {
			return nil
		}
		rep.Decomposed++
		if !a.keepBlobs {
			freed := false
			if err := a.freeOpened(ctx, b.h, "", &freed); err != nil {
				return err
			}
			if freed {
				rep.Trashed += b.size
			}
		}
		return nil
	})
}

// taskName names an object's task: the path its container recorded, or its hash.
func taskName(h Hash, hint Hint) string {
	if hint.Path != "" {
		return hint.Path
	}
	return h.String()
}

type rescanJob struct {
	h     Hash
	tries []rescanTry // a hint of each kind there is something to try under
}

type rescanTry struct {
	hint Hint
	sub  analyzers
}

// builtJobs lists the objects of tgt to analyze again, as rescanBuilt does, largest first, and
// counts the packed ones with nothing left to try.
func (a *Archive) builtJobs(ans analyzers, prov map[Hash]map[string]int, tgt map[Hash]Target, hints *hintSet, triedOf func(Hash, string) ([]string, error), t *Task) ([]rescanJob, int, error) {
	type cand struct {
		h    Hash
		size int64
	}
	var cands []cand
	for h, t := range tgt {
		cands = append(cands, cand{h, t.Size})
	}
	slices.SortFunc(cands, func(x, y cand) int { return cmp.Compare(y.size, x.size) })
	var todo []rescanJob
	skipped := 0
	for _, c := range cands {
		t.Add(1)
		have := prov[c.h]
		job := rescanJob{h: c.h}
		for _, hint := range hints.all(c.h) {
			tried, err := triedOf(c.h, hint.Kind)
			if err != nil {
				return nil, 0, err
			}
			// Decomposed: only the analyzers whose version beats the recipe's, the same name.
			// Packed: every analyzer. Either way, not already tried.
			var sub analyzers
			for i, an := range ans.list {
				id := an.ID()
				v, ok := have[id.Name]
				if (have == nil || ok && id.Version > v) && !slices.Contains(tried, ans.key(i, hint.Kind)) {
					sub.add(ans, i)
				}
			}
			switch {
			case len(sub.list) == 0 || have == nil && slices.Contains(tried, TriedRaw):
			case have == nil:
				// Its children are new: every analyzer, as for a blob. decompose skips those
				// that tried the object itself.
				job.tries = append(job.tries, rescanTry{hint, ans})
			default:
				job.tries = append(job.tries, rescanTry{hint, sub})
			}
		}
		if len(job.tries) > 0 && have == nil {
			part, err := a.isPart(c.h)
			if err != nil {
				return nil, 0, err
			}
			if part {
				job.tries = nil
			}
		}
		if len(job.tries) > 0 {
			todo = append(todo, job)
		} else if have == nil {
			skipped++
		}
	}
	return todo, skipped, nil
}

// isPart is whether h is built as a part of a joined file. What is in it was found in that file:
// an analyzer new since would store it again, cut as the parts are. One tried before it was joined
// is not marked TriedRaw.
func (a *Archive) isPart(h Hash) (bool, error) {
	rs, err := a.store.Recipes(h)
	return slices.ContainsFunc(rs, func(r *Recipe) bool { return r.Meta != nil && r.Meta.Analyzer == metaPart }), err
}

// rescanBuilt re-analyzes each decomposed object with the analyzers whose version now
// exceeds the one that gave it a recipe, so a later analyzer version decomposes what an
// earlier one left in the residue; and each packed blob (in tgt, not prov) with the analyzers
// that have not tried it, as Rescan does a blob (builtJobs). The object is built from what it
// already has, and any recipe proposed is added beside the old; the planner and gc
// -prune-recipes decide what the new recipe frees. Nothing is built until an analyzer has not
// already tried it, so a settled store does no work. With objTasks, each object is a top task.
func (a *Archive) rescanBuilt(ctx context.Context, todo []rescanJob, prov map[Hash]map[string]int, tgt map[Hash]Target, hints *hintSet, rep *RescanReport, objTasks bool) error {
	var mu sync.Mutex
	sizes := map[Hash]int64{}
	for _, j := range todo {
		sizes[j.h] = tgt[j.h].Size
	}
	joined := rep.joining(&mu)
	return concurrently(ctx, a, "revising", todo, func(j rescanJob) Hash { return j.h }, sizes, hints.kind, func(a *Archive, j rescanJob, prog *progress, pool *idlePool) error {
		claimed := claimObject(a, j.h)
		defer claimed.release()
		octx, t := a.withTask(objParent(ctx, prog, objTasks, j.h), "object", hints.name(j.h), tgt[j.h].Size)
		defer t.End()
		prog.track(j.h, t)
		packed := prov[j.h] == nil
		ok, tried := false, false
		for _, try := range j.tries {
			sub, err := a.untried(j.h, try, packed)
			if err != nil {
				return err
			} else if len(sub.list) == 0 { // revised meanwhile, under another kind or by another rescan
				continue
			}
			tried = true
			told := joined
			if !packed { // sub may lack what opens the joined file
				told = nil
			}
			did, err := a.reanalyze(octx, j.h, tgt[j.h], try.hint, sub, prog, pool, told)
			if a.passOver(rep, &mu, j.h, err) {
				return nil
			} else if err != nil {
				return err
			}
			ok = ok || did
		}
		if !tried {
			mu.Lock()
			rep.Skipped++
			mu.Unlock()
			return nil
		}
		prog.mix.outcome(j.h, ok)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case packed:
			rep.Tried++
			if ok {
				rep.Decomposed++
			}
		case ok:
			rep.Revised++
		}
		return nil
	})
}

// untried is try's analyzers that neither tried h nor gave it a recipe at their version, as
// the store has it now: another rescan may have revised it since the job was listed. A
// packed object keeps every analyzer, unless it has been decomposed since.
func (a *Archive) untried(h Hash, try rescanTry, packed bool) (analyzers, error) {
	tried, err := a.store.Tried(h, try.hint.Kind)
	if err != nil {
		return analyzers{}, err
	}
	rs, err := a.store.Recipes(h)
	if err != nil {
		return analyzers{}, err
	}
	have := map[Hash]map[string]int{}
	for _, r := range rs {
		noteRecipe(r.Target, r.Meta, have, map[Hash]Target{})
	}
	if packed {
		if have[h] != nil {
			return analyzers{}, nil
		}
		return try.sub, nil // every analyzer, for its children: decompose skips those that tried it
	}
	var sub analyzers
	for i, an := range try.sub.list {
		id := an.ID()
		if v, ok := have[h][id.Name]; (!ok || id.Version > v) && !slices.Contains(tried, try.sub.key(i, try.hint.Kind)) {
			sub.add(try.sub, i)
		}
	}
	return sub, nil
}

// rescanClaims are the objects a rescan of any Archive in this process is working on: two
// on one store wait for each other's object rather than both decomposing it.
var rescanClaims objLocks

// objClaim is a rescan's hold on an object.
type objClaim struct{ release func() }

// claimObject waits until no other rescan in this process holds h, and holds it. Let go of,
// it is held on until the batch's next commit, so the next rescan to take it reads what this
// one did with it.
func claimObject(a *Archive, h Hash) objClaim {
	unlock := rescanClaims.lock(h)
	return objClaim{func() {
		if a.work != nil {
			a.work.keepClaim(unlock)
		} else {
			unlock()
		}
	}}
}

// concurrently runs fn on items, in the order given, always a.jobs at a time while any are
// left. They go in groups of a.jobs, each with a batch and an idle pool of its own, so that
// what those hold (pins, claims, files deleted, alias work queued) is let go of throughout a
// long pass; the next group opens once this one's last item has started, whatever still runs.
// Only a store with one batch for everyone (a Batcher, not a ScopedBatcher) has each group
// end before the next. The first failure starts nothing more, and is returned once what runs
// has ended: its own group's writes since their last checkpoint are lost, the others' kept.
// With WithIngestAliases, the objects a group stores get their aliases as ingest's do, read
// while they are at hand.
func concurrently[T any](ctx context.Context, a *Archive, verb string, items []T, id func(T) Hash, sizes map[Hash]int64, kindOf func(Hash) string, fn func(*Archive, T, *progress, *idlePool) error) error {
	if len(items) == 0 {
		return ctx.Err()
	}
	ids := make([]Hash, len(items))
	for i, it := range items {
		ids[i] = id(it)
	}
	prog := newProgress(a, verb, ids, sizes)
	mix := newMixEstimator(ids, a.jobs, sizes, kindOf)
	prog.mu.Lock() // it may be logging already
	prog.mix = mix
	prog.mu.Unlock()
	if len(items) > 1 { // of one there is no mix to learn, and how far it has got tells more
		prog.estimateBy(prog.mix.estimate)
	}
	defer prog.stop()
	_, scoped := a.store.(ScopedBatcher)
	_, batcher := a.store.(Batcher)
	overlap := scoped || !batcher || a.work != nil

	going, halt := context.WithCancel(ctx) // what runs is not cancelled by it, alias work is
	defer halt()
	var once sync.Once
	var first error
	fail := func(err error) {
		once.Do(func() { first = err })
		halt()
	}
	slots := make(chan struct{}, a.jobs)
	slot := func() bool {
		select {
		case slots <- struct{}{}:
			return going.Err() == nil
		case <-going.Done():
			return false
		}
	}
	takes := make(chan struct{}, a.jobs) // each has the memory of a build
	var ending poolsEnding
	run := func(a *Archive, group []T, started func()) (err error) {
		stop := a.checkpoints(fail)
		defer func() {
			if cerr := stop(); err == nil {
				err = cerr
			}
		}()
		pool, err := a.startIdle(going, verb, takes)
		if err != nil {
			return err
		}
		var g errgroup.Group
		for i, it := range group {
			if i > 0 && !slot() { // the first has its slot already
				break
			}
			h := id(it)
			var holds int64
			if len(ids) > 1 {
				// Before its turn begins, and before it claims what others may wait for.
				if holds = a.passMemory(going, h, sizes[h]); holds > 0 {
					err := a.passMem.acquire(going, holds)
					if err == nil && going.Err() != nil { // what failed gave it back
						a.passMem.release(holds)
						err = going.Err()
					}
					if err != nil {
						<-slots
						break
					}
				}
			}
			prog.begin(h)
			prog.mix.begin(h)
			g.Go(func() error {
				defer func() { <-slots }()
				if holds > 0 {
					defer a.passMem.release(holds)
				}
				defer prog.end(h)
				defer prog.mix.end(h)
				err := fn(a, it, prog, pool)
				if err != nil {
					fail(err)
				}
				return err
			})
		}
		started()
		err = g.Wait()
		if pool != nil {
			pool.ownWorkEnded()
			ending.add(pool)
			a.gateIngestEnded()
			pool.finish(nil, nil)
			ending.remove(pool)
		}
		return err
	}
	var groups sync.WaitGroup
	for len(items) > 0 && ending.wait(going, a.jobs) && slot() {
		group := items[:min(a.jobs, len(items))]
		items = items[len(group):]
		started := make(chan struct{})
		groups.Go(func() {
			start := sync.OnceFunc(func() { close(started) })
			defer start()
			if err := a.batch(func(a *Archive) error { return run(a, group, start) }); err != nil {
				fail(err)
			}
		})
		<-started
		if !overlap {
			groups.Wait()
		}
	}
	groups.Wait()
	return cmp.Or(first, ctx.Err())
}

// poolsEnding are the pools of a pass's groups whose own work has ended. While other groups
// work, theirs gets only the cores left idle, so a pass that never waited for it could pile
// it up to its end.
type poolsEnding struct {
	mu sync.Mutex
	ps map[*idlePool]struct{}
}

func (e *poolsEnding) add(p *idlePool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ps == nil {
		e.ps = map[*idlePool]struct{}{}
	}
	e.ps[p] = struct{}{}
}

func (e *poolsEnding) remove(p *idlePool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.ps, p)
}

func (e *poolsEnding) owed() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for p := range e.ps {
		n += p.owed()
	}
	return n
}

// wait waits until they owe fewer than most objects between them, so that a few slow ones
// hold nothing up; it is false once ctx is done.
func (e *poolsEnding) wait(ctx context.Context, most int) bool {
	for e.owed() >= most && ctx.Err() == nil {
		time.Sleep(endingPoll)
	}
	return ctx.Err() == nil
}

const endingPoll = 10 * time.Millisecond

// reanalyze builds object h from what is stored and offers it to sub's analyzers, adding any
// recipe they propose beside the ones it already has. With joined, sub being every analyzer, the
// spans of a container are joined as ingest does, and it is told of each file made.
func (a *Archive) reanalyze(ctx context.Context, h Hash, target Target, hint Hint, sub analyzers, prog *progress, pool *idlePool, joined func(Hash)) (bool, error) {
	var ok bool
	var failures int64
	err := a.readAgain(ctx, h, func() (err error) {
		obj := &builtObject{a: a, ctx: ctx, h: h, d: target.Digests(), hint: hint, prog: prog}
		defer obj.discard()
		s := a.newSession(sub)
		s.idle, s.barred = pool, setOf(h)
		s.retries, s.joined = joined != nil, joined
		defer a.letSpansGo(s, nil)
		ok, err = a.decompose(ctx, obj, 0, s, &ancestors{h: h})
		failures = obj.readFailures()
		if err == nil {
			err = a.openSpans(ctx, s)
		}
		return err
	})
	if err == nil && !ok && failures > 0 { // its head may build where the rest does not
		if b, berr := a.buildsNow(ctx, h); berr != nil {
			return false, berr
		} else if !b {
			return false, &UnbuildableError{h, []string{"nothing stored builds it"}}
		}
	}
	return ok, err
}

// builtObject is h, built only as far as it is read: its head by a range build, for
// sniffing, and the whole of it at the first read past that, for an analyzer that sniffed it.
// An object no analyzer wants is never built whole.
type builtObject struct {
	a    *Archive
	ctx  context.Context
	h    Hash
	d    Digests
	hint Hint
	prog *progress

	mu    sync.Mutex
	head  []byte // nil until read
	err   error
	begun bool // the rest is, or is being, built: the head is read from it too

	once    sync.Once // the rest, read at random
	in      *nodeInput
	release func()
	r       io.ReaderAt
	rerr    error
	rmu     sync.RWMutex // reads of r against discard and rebuild
	gone    bool
	whole   bool         // planned whole
	failed  atomic.Int64 // reads that failed short of the end
}

// readFailures counts an object's reads that failed short of its end: what an analyzer says
// after one is not a verdict on the object.
type readFailures interface{ readFailures() int64 }

func (o *builtObject) readFailures() int64 { return o.failed.Load() }

func (o *builtObject) ReadAt(p []byte, off int64) (int, error) {
	n, err := o.readAt(p, off)
	if err != nil && err != io.EOF {
		o.failed.Add(1)
	}
	return n, err
}

func (o *builtObject) readAt(p []byte, off int64) (int, error) {
	o.mu.Lock()
	// Not once an analyzer has read the rest: planned then, the head may be built from children
	// held for it, which read through o.
	if o.head == nil && o.err == nil && !o.begun && off+int64(len(p)) <= min(o.d.Size, headSize) {
		o.head, o.err = o.buildHead()
	}
	head, err := o.head, o.err
	o.begun = o.begun || err == nil && (head == nil || off+int64(len(p)) > int64(len(head)))
	o.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if head == nil || off+int64(len(p)) > int64(len(head)) {
		o.once.Do(func() {
			if o.rerr = o.build(o.a.planRange); isLazy(o.rerr) {
				o.rebuild()
			}
		})
		n, err := o.readBuilt(p, off)
		if isLazy(err) {
			o.rebuild()
			n, err = o.readBuilt(p, off)
		}
		return n, err
	}
	{
		if off >= int64(len(head)) {
			return 0, io.EOF
		}
		n := copy(p, head[off:])
		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}
}

func (o *builtObject) buildHead() ([]byte, error) {
	rc, err := o.a.OpenRange(o.ctx, o.h, 0, min(o.d.Size, headSize))
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err == nil && b == nil {
		b = []byte{}
	}
	return b, err
}

func (o *builtObject) readBuilt(p []byte, off int64) (int, error) {
	o.rmu.RLock()
	defer o.rmu.RUnlock()
	if o.gone {
		return 0, fmt.Errorf("reassemble: %s read after its analysis: %w", o.h, context.Canceled)
	}
	if o.rerr != nil {
		return 0, o.rerr
	}
	return o.r.ReadAt(p, off)
}

// rebuild reads the object by a whole plan from here on, a choice made lazily having failed.
func (o *builtObject) rebuild() {
	o.rmu.Lock()
	defer o.rmu.Unlock()
	if o.whole || o.gone {
		return
	}
	o.whole = true
	o.letGo()
	o.rerr = o.build(o.a.planFor)
}

// build reads the object at random as an op reads an input: through its op if Random, else
// from a build of it shared with its other readers, read as it is written. Built whole and
// checked first, a 2 GiB image waited for all of it before its analyzer read an inode. What
// is read is unchecked: the recipe an analyzer proposes from it is checked as any is. Planned
// lazily, a part cut from an image of 400,000 objects looks up those it is made of.
func (o *builtObject) build(plan func(context.Context, Hash) (*node, error)) error {
	release, err := o.a.pinRead(o.h)
	if err != nil {
		return err
	}
	n, err := plan(o.ctx, o.h)
	if err != nil {
		release()
		return err
	}
	o.in, o.release = &nodeInput{a: o.a, ctx: withPath(o.ctx), n: n}, release
	ra, err := o.in.ReaderAt()
	if err != nil {
		return err
	}
	o.r = o.prog.readerAt(o.h, ra)
	return nil
}

// discard waits for the reads under way, and lets go of what they read.
func (o *builtObject) discard() {
	o.rmu.Lock()
	o.gone = true
	o.rmu.Unlock()
	o.letGo()
}

func (o *builtObject) letGo() {
	if o.in != nil {
		o.in.close()
	}
	if o.release != nil {
		o.release()
	}
	o.in, o.release = nil, nil
}

// Parts are those of the recipes that join it.
func (o *builtObject) Parts() [][]int64 {
	rs, err := o.a.store.Recipes(o.h)
	if err != nil {
		o.failed.Add(1) // so that no verdict is recorded without them
		return nil
	}
	var out [][]int64
	for _, r := range rs {
		if parts := joinedParts(r); parts != nil {
			out = append(out, partSizes(parts))
		}
	}
	return out
}

func (o *builtObject) Size() int64      { return o.d.Size }
func (o *builtObject) Digests() Digests { return o.d }
func (o *builtObject) Hint() Hint       { return o.hint }

// rescanBlob decomposes blob h in session s.
func (a *Archive) rescanBlob(ctx context.Context, h Hash, hint Hint, s *session, prog *progress) (bool, error) {
	bl, err := a.store.OpenBlob(h)
	if err != nil {
		return false, err
	}
	defer bl.Close()
	// A recipe for it is checked against h, so bytes changed at rest are not named h.
	obj := &blobObject{prog.readerAt(h, bl), Digests{h, bl.Size()}, hint}
	return a.decompose(ctx, obj, 0, s, &ancestors{h: h})
}

type blobObject struct {
	b    io.ReaderAt
	d    Digests
	hint Hint
}

func (o *blobObject) ReadAt(p []byte, off int64) (int, error) { return o.b.ReadAt(p, off) }
func (o *blobObject) Size() int64                             { return o.d.Size }
func (o *blobObject) Digests() Digests                        { return o.d }
func (o *blobObject) Hint() Hint                              { return o.hint }

// Redo offers every object analyzer (a name, or name@version) decomposed to the registered
// analyzer of that name again, and replaces its recipes by that analyzer with the one it
// proposes now: what a recipe's form gains (an index its ranges read by) reaches objects
// stored before. The object is built from what it has; one the analyzer no longer
// decomposes keeps its recipes. Tried counts the objects offered, Revised those replaced.
func (a *Archive) Redo(ctx context.Context, analyzer string) (RescanReport, error) {
	return a.RedoWith(ctx, analyzer, RedoOptions{})
}

// RedoOptions narrow Redo.
type RedoOptions struct {
	// Select picks which of the analyzer's recipes are redone (nil: all): an object is offered
	// for those alone, and only they are replaced.
	Select func(*Recipe) bool
	// Avoid are ops the analyzer is asked not to propose for an object offered (Avoided): a
	// recipe it proposes with one anyway is dropped, and the object keeps the one it had.
	Avoid []string
	// Smaller keeps an object's recipes unless the one proposed now has fewer bytes of inputs.
	Smaller bool
	// DryRun offers nothing: Selected and SelectedBytes count what would be.
	DryRun bool
	// Opaque narrows the recipes to those whose members are all blobs no analyzer
	// decomposed: what a false proposal leaves, its members unreadable.
	Opaque bool
	// Drop rechecks the selected recipes instead of redoing them (the analyzer must be a
	// Rechecker): an object with one its analyzer would not propose now is kept as a blob,
	// built from what the store has and checked against its identity hash, and that recipe
	// removed. Nothing is analyzed again, so no secrets are needed; a dry run rechecks.
	Drop bool
	// HeadOnly, with Drop, rechecks only as far as a recipe's head settles it: one only a full
	// read could is counted in Unsettled and left as it is.
	HeadOnly bool
	// Better narrows the recipes to those the analyzer (a Reconsiderer) has a better reading
	// for now, by their inputs' heads: nothing else is built. A dry run finds them all, and
	// the guesses left (RescanReport.Guessed).
	Better bool
}

// RedoOp is the RedoOptions that move recipes by op, of objects of minSize bytes and up, to
// whatever else their analyzer proposes now: an object it proposes nothing else for keeps
// its recipe.
func RedoOp(op string, minSize int64) RedoOptions {
	return RedoOptions{
		Select: func(r *Recipe) bool { return r.Op == op && r.Target.Size >= minSize },
		Avoid:  []string{op},
	}
}

// RedoSide is the RedoOptions that offer again the recipes by op, of objects of minSize bytes
// and up, whose inputs past the first (what a deflate op needs beside the plain text) are at
// least share of the object: a better model of the encoder may need less, and a recipe is
// replaced only by a smaller one.
func RedoSide(op string, minSize int64, share float64) RedoOptions {
	return RedoOptions{
		Select: func(r *Recipe) bool {
			return r.Op == op && r.Target.Size >= minSize && len(r.Inputs) > 1 &&
				float64(inputBytes(r.Inputs[1:])) >= share*float64(r.Target.Size)
		},
		Smaller: true,
	}
}

func inputBytes(in []InputSpec) (n int64) {
	for _, s := range in {
		if s.Ref != nil {
			n += s.Ref.Size
		} else {
			n += int64(len(s.Data))
		}
	}
	return n
}

type avoidKey struct{}

type avoiding struct {
	h   Hash
	ops []string
}

// Avoided reports whether the analysis ctx carries is asked not to propose op for obj
// (RedoOptions.Avoid): an analyzer with another way to decompose it tries only that, and
// fails rather than spend time on a recipe that would be dropped.
func Avoided(ctx context.Context, obj Object, op OpID) bool {
	v, ok := ctx.Value(avoidKey{}).(avoiding)
	return ok && obj.Digests().ID == v.h && slices.Contains(v.ops, op.String())
}

// RedoWith is Redo narrowed by o. Selected and SelectedBytes count the objects it offers.
func (a *Archive) RedoWith(ctx context.Context, analyzer string, o RedoOptions) (RescanReport, error) {
	defer a.writing()()
	name, _, _ := strings.Cut(analyzer, "@")
	var sub analyzers
	ans := a.analyzers()
	for i, an := range ans.list {
		if an.ID().Name == name {
			sub.add(ans, i)
		}
	}
	if len(sub.list) == 0 {
		return RescanReport{}, fmt.Errorf("reassemble: no analyzer %q registered", name)
	}
	matches := func(an string) bool { return strings.HasPrefix(an, name+"@") }
	selected := func(r *Recipe) bool {
		return r.Meta != nil && matches(r.Meta.Analyzer) && (o.Select == nil || o.Select(r)) && (!o.Opaque || a.membersOpaque(r))
	}
	hints := newHintSet()
	tgt := map[Hash]Target{}
	recs := map[Hash][]*Recipe{}
	if err := a.store.AllRecipes(func(r *Recipe) error {
		if r.Meta == nil {
			return nil
		}
		for _, e := range r.Meta.Entries {
			if in := r.Inputs[e.Input]; in.Ref != nil {
				hints.add(in.Ref.ID, Hint{Path: e.Path, Kind: e.Kind, Group: containerGroup(r.Target.ID)})
			}
		}
		if selected(r) {
			tgt[r.Target.ID] = r.Target
			recs[r.Target.ID] = append(recs[r.Target.ID], r)
		}
		return nil
	}); err != nil {
		return RescanReport{}, err
	}
	var todo []Hash
	sizes := map[Hash]int64{}
	var rep RescanReport
	for h, t := range tgt {
		todo = append(todo, h)
		sizes[h] = t.Size
		rep.Selected++
		rep.SelectedBytes += t.Size
	}
	slices.SortFunc(todo, func(x, y Hash) int { return cmp.Compare(sizes[y], sizes[x]) })
	if o.Drop {
		rc, ok := sub.list[0].(Rechecker)
		if !ok {
			return rep, fmt.Errorf("reassemble: analyzer %q cannot recheck its recipes", name)
		}
		return rep, a.undoRefused(ctx, rc, recs, todo, tgt, hints, o, &rep)
	}
	var worse map[Hash]bool // recipe IDs, with Better
	if o.Better {
		rc, ok := sub.list[0].(Reconsiderer)
		if !ok {
			return rep, fmt.Errorf("reassemble: analyzer %q cannot reconsider its recipes", name)
		}
		var err error
		if worse, err = a.reconsider(ctx, rc, todo, recs, &rep); err != nil {
			return rep, err
		}
		todo = rep.Better
		rep.Selected, rep.SelectedBytes = len(todo), 0
		for _, h := range todo {
			rep.SelectedBytes += sizes[h]
		}
	}
	if o.DryRun {
		return rep, nil
	}
	var mu sync.Mutex
	err := concurrently(ctx, a, "redoing", todo, func(h Hash) Hash { return h }, sizes, hints.kind, func(a *Archive, h Hash, prog *progress, pool *idlePool) error {
		octx, t := a.withTask(ctx, "object", hints.name(h), sizes[h])
		defer t.End()
		prog.track(h, t)
		before, err := a.recipesWhere(h, func(r *Recipe) bool { return r.Meta != nil && matches(r.Meta.Analyzer) })
		if err != nil {
			return err
		}
		if len(o.Avoid) > 0 {
			octx = context.WithValue(octx, avoidKey{}, avoiding{h, o.Avoid})
		}
		ok := false
		for _, hint := range hints.all(h) {
			if ok, err = a.reanalyze(octx, h, tgt[h], hint, sub, prog, pool, nil); a.passOver(&rep, &mu, h, err) {
				return nil
			} else if err != nil {
				return err
			} else if ok {
				break
			}
		}
		prog.mix.outcome(h, ok)
		replaced := false
		if ok {
			now, err := a.recipesWhere(h, func(r *Recipe) bool { return r.Meta != nil && matches(r.Meta.Analyzer) })
			if err != nil {
				return err
			}
			least := int64(math.MaxInt64) // the smallest recipe up for replacement
			for _, r := range before {
				if o.Smaller && selected(r) {
					least = min(least, inputBytes(r.Inputs))
				}
			}
			fresh := false
			for id, r := range now {
				switch {
				case before[id] != nil:
				case slices.Contains(o.Avoid, r.Op), inputBytes(r.Inputs) >= least: // the old stays
					if _, err := a.free(ctx, h, deletion{recipes: []Hash{id}, why: ReasonRedone}); err != nil {
						return err
					}
				default:
					fresh = true
				}
			}
			if o.Better { // what it proposes may be there already, beside the worse
				for id := range now {
					fresh = fresh || !worse[id]
				}
			}
			for id, r := range before {
				if fresh && selected(r) && (worse == nil || worse[id]) { // a new one beside it: the old goes
					freed, err := a.free(ctx, h, deletion{recipes: []Hash{id}, why: ReasonRedone})
					if err != nil {
						return err
					}
					if !freed {
						a.logf("%s: redone, but keeping its old recipe: it does not build without it", h)
					}
					replaced = replaced || freed
				}
			}
		}
		mu.Lock()
		defer mu.Unlock()
		rep.Tried++
		if replaced {
			rep.Revised++
		}
		return nil
	})
	return rep, err
}

// reconsider asks rc of each recipe of todo: the IDs of those it has better for, whose
// objects go in rep.Better, those with only guesses in rep.Guessed, both in todo's order.
func (a *Archive) reconsider(ctx context.Context, rc Reconsiderer, todo []Hash, recs map[Hash][]*Recipe, rep *RescanReport) (map[Hash]bool, error) {
	worse := map[Hash]bool{}
	better, guess := map[Hash]bool{}, map[Hash]bool{}
	var mu sync.Mutex
	ctx, t := a.countTask(ctx, "reconsidering", "", "objects", int64(len(todo)))
	defer t.End()
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(max(a.jobs, 1))
	for _, h := range todo {
		g.Go(func() error {
			defer t.Add(1)
			for _, r := range recs[h] {
				input, done := a.recipeInputs(ctx, r, nil)
				b, u, err := rc.Reconsider(ctx, r, input)
				done()
				if err != nil {
					return fmt.Errorf("reassemble: reconsidering %s: %w", h, err)
				}
				id, err := r.ID()
				if err != nil {
					return err
				}
				mu.Lock()
				if b {
					worse[id], better[h] = true, true
				}
				guess[h] = guess[h] || u
				mu.Unlock()
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	for _, h := range todo {
		switch {
		case better[h]:
			rep.Better = append(rep.Better, h)
		case guess[h]:
			rep.Guessed = append(rep.Guessed, h)
		}
	}
	return worse, nil
}

// undoRefused is RedoWith with Drop: each selected recipe is rechecked by its analyzer, and
// an object with one it refuses is kept as a blob, those recipes gone. A dry run only
// rechecks. Heads go first, all of them: most recipes are settled there, so a count has most
// of its answer early; then the objects left, smallest first, each read to its end.
func (a *Archive) undoRefused(ctx context.Context, rc Rechecker, recs map[Hash][]*Recipe, todo []Hash, tgt map[Hash]Target, hints *hintSet, o RedoOptions, rep *RescanReport) error {
	type check struct{ refused, unsettled []*Recipe }
	checks := make(map[Hash]*check, len(todo))
	n := 0
	for _, h := range todo {
		checks[h] = &check{}
		n += len(recs[h])
	}
	var mu sync.Mutex
	hctx, ht := a.countTask(ctx, "rechecking heads", "", "recipes", int64(n))
	g, gctx := errgroup.WithContext(hctx)
	g.SetLimit(max(a.jobs, 1))
	for _, h := range todo {
		c := checks[h]
		g.Go(func() error {
			for _, r := range recs[h] {
				ok, settled, err := a.recheck(gctx, rc, r, false, nil)
				if a.passOver(rep, &mu, h, err) {
					ht.Add(1)
					continue
				} else if err != nil {
					return fmt.Errorf("reassemble: rechecking %s: %w", h, err)
				}
				ht.Add(1)
				mu.Lock()
				switch {
				case !settled:
					c.unsettled = append(c.unsettled, r)
				case !ok:
					c.refused = append(c.refused, r)
				}
				if settled {
					rep.Tried++
				}
				mu.Unlock()
			}
			return nil
		})
	}
	err := g.Wait()
	ht.End()
	if err != nil {
		return err
	}
	var work []Hash
	sizes := map[Hash]int64{}
	refused, unsettled := 0, 0
	for _, h := range todo {
		c := checks[h]
		switch {
		case len(c.refused) > 0:
			refused++
		case len(c.unsettled) > 0:
			unsettled++
			if o.HeadOnly {
				rep.Unsettled++
				continue
			}
		default:
			continue
		}
		if len(c.refused) == 0 || !o.DryRun {
			work = append(work, h)
			sizes[h] = tgt[h].Size
		}
	}
	a.logf("rechecked %d recipes by their heads: %d objects refused, %d need a full read", n, refused, unsettled)
	slices.SortFunc(work, func(x, y Hash) int { return cmp.Compare(sizes[x], sizes[y]) })
	for _, h := range todo {
		if c := checks[h]; len(c.refused) > 0 && o.DryRun {
			rep.Dropped++
			rep.Undone = append(rep.Undone, h)
		}
	}
	err = concurrently(ctx, a, "redoing", work, func(h Hash) Hash { return h }, sizes, hints.kind, func(a *Archive, h Hash, prog *progress, _ *idlePool) error {
		octx, t := a.withTask(ctx, "object", hints.name(h), sizes[h])
		defer t.End()
		prog.track(h, t)
		c := checks[h]
		for _, r := range c.unsettled {
			if len(c.refused) > 0 {
				break
			}
			// Reads outside t, which counts them by offset: a build under it would be
			// counted twice.
			ok, _, err := a.recheck(ctx, rc, r, true, t)
			if a.passOver(rep, &mu, h, err) {
				return nil
			} else if err != nil {
				return fmt.Errorf("reassemble: rechecking %s: %w", h, err)
			}
			mu.Lock()
			rep.Tried++
			mu.Unlock()
			if !ok {
				c.refused = append(c.refused, r)
			}
		}
		if len(c.refused) == 0 {
			return nil
		}
		if !o.DryRun {
			if err := a.keepAsBlob(octx, h, tgt[h]); a.passOver(rep, &mu, h, err) {
				return nil
			} else if err != nil {
				return err
			}
			for _, r := range c.refused {
				id, err := r.ID()
				if err != nil {
					return err
				}
				if _, err := a.free(ctx, h, deletion{recipes: []Hash{id}, why: ReasonRedone}); err != nil {
					return err
				}
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if !slices.Contains(rep.Undone, h) {
			rep.Dropped++
			rep.Undone = append(rep.Undone, h)
		}
		return nil
	})
	slices.SortFunc(rep.Undone, func(x, y Hash) int { return bytes.Compare(x[:], y[:]) })
	return err
}

// recheck rechecks r through rc, reading its inputs from the store; t, if set, is raised to
// the furthest offset read.
func (a *Archive) recheck(ctx context.Context, rc Rechecker, r *Recipe, full bool, t *Task) (ok, settled bool, err error) {
	input, done := a.recipeInputs(ctx, r, t)
	defer done()
	return rc.Recheck(ctx, r, input, full)
}

// recipeInputs opens r's inputs from the store, until done; t as in recheck.
func (a *Archive) recipeInputs(ctx context.Context, r *Recipe, t *Task) (input func(int) (io.ReaderAt, int64, error), done func()) {
	var opened []*rangeReaderAt
	return func(i int) (io.ReaderAt, int64, error) {
			in := r.Inputs[i]
			if in.Ref == nil {
				return bytes.NewReader(in.Data), int64(len(in.Data)), nil
			}
			ra := &rangeReaderAt{a: a, ctx: ctx, h: in.Ref.ID, size: in.Ref.Size, task: t}
			opened = append(opened, ra)
			return ra, in.Ref.Size, nil
		}, func() {
			for _, ra := range opened {
				ra.Close()
			}
		}
}

// rangeReaderAt reads an object at random through OpenRange, reading on from where the last
// read ended without opening it again.
type rangeReaderAt struct {
	a    *Archive
	ctx  context.Context
	h    Hash
	size int64
	r    io.ReadCloser
	at   int64
	task *Task // raised to how far it has been read
}

func (r *rangeReaderAt) Close() {
	if r.r != nil {
		r.r.Close()
		r.r = nil
	}
}

func (r *rangeReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.size {
		return 0, io.EOF
	}
	if r.r == nil || off != r.at {
		if r.r != nil {
			r.r.Close()
		}
		var err error
		if r.r, err = r.a.OpenRange(r.ctx, r.h, off, r.size-off); err != nil {
			r.r = nil
			return 0, err
		}
		r.at = off
	}
	want := min(int64(len(p)), r.size-off)
	n, err := io.ReadFull(r.r, p[:want])
	r.at += int64(n)
	r.task.raise(r.at)
	if err == nil && want < int64(len(p)) {
		err = io.EOF
	}
	return n, err
}

// membersOpaque reports whether every member r lists is a blob no analyzer decomposed.
func (a *Archive) membersOpaque(r *Recipe) bool {
	if r.Meta == nil || len(r.Meta.Entries) == 0 {
		return false
	}
	for _, e := range r.Meta.Entries {
		in := r.Inputs[e.Input]
		if in.Ref == nil {
			continue
		}
		if _, err := a.store.BlobSize(in.Ref.ID); err != nil {
			return false
		}
		if rs, err := a.store.Recipes(in.Ref.ID); err != nil || len(rs) > 0 {
			return false
		}
	}
	return true
}

// keepAsBlob stores h as a blob, built from what the store has, unless it is one already.
func (a *Archive) keepAsBlob(ctx context.Context, h Hash, t Target) error {
	if _, err := a.store.BlobSize(h); err == nil {
		return nil
	}
	if _, err := a.pin(h); err != nil {
		return err
	}
	f, err := a.store.CreateBlobTemp()
	if err != nil {
		return err
	}
	dg := a.newDigester(t.Size)
	if err := a.Build(ctx, h, io.MultiWriter(f, dg)); err != nil {
		f.Discard()
		return err
	}
	d := dg.Sum()
	if d.ID != h || d.Size != t.Size {
		f.Discard()
		return fmt.Errorf("reassemble: %s built as %s, %d bytes", h, d.ID, d.Size)
	}
	return a.store.AdoptBlob(f, d)
}

// recipesWhere is h's recipes that keep picks, by id.
func (a *Archive) recipesWhere(h Hash, keep func(*Recipe) bool) (map[Hash]*Recipe, error) {
	rs, err := a.store.Recipes(h)
	if err != nil {
		return nil, err
	}
	out := map[Hash]*Recipe{}
	for _, r := range rs {
		if keep(r) {
			id, err := r.ID()
			if err != nil {
				return nil, err
			}
			out[id] = r
		}
	}
	return out, nil
}

// containerGroup is the Hint.Group of the members of container h, as rescan offers them.
func containerGroup(h Hash) string { return "c" + h.String() }

// TriedAller is a Store that reads every object's tried keys at once: a query an object
// was most of planning a rescan of a store of 270,000.
type TriedAller interface {
	// AllTried calls fn with every row, in any order, one call at a time, until ctx is done, and
	// total, if it can tell, with about how many there are, again as it learns better.
	AllTried(ctx context.Context, total func(int64), fn func(h Hash, kind string, tried []string) error) error
}

// triedOf is Tried for every object, read at once from a TriedAller, its rows counted on t.
func (a *Archive) triedOf(ctx context.Context, t *Task) (func(Hash, string) ([]string, error), error) {
	ta, ok := a.store.(TriedAller)
	if !ok {
		return a.store.Tried, nil
	}
	all := map[triedKey][]string{}
	total := func(n int64) { t.Set(int64(len(all)), max(n, int64(len(all)))) }
	if err := ta.AllTried(ctx, total, func(h Hash, kind string, tried []string) error {
		all[triedKey{h, kind}] = tried
		t.Add(1)
		return nil
	}); err != nil {
		return nil, err
	}
	return func(h Hash, kind string) ([]string, error) { return all[triedKey{h, kind}], nil }, nil
}

type triedKey struct {
	h    Hash
	kind string
}

func (a *Archive) generation() (Generation, bool) {
	g, ok := a.store.(Generationer)
	if !ok {
		return Generation{}, false
	}
	gen, err := g.Generation()
	return gen, err == nil
}

// rescanSettled is the last Rescan that found nothing to do: until the store's blobs or
// recipes or the analyzers change, the next finds the same, and is not planned again.
type rescanSettled struct {
	mu    sync.Mutex
	ok    bool
	gen   Generation
	news  News
	keys  string // the analyzers' keys, and their kind fingerprints for kinds
	kinds []string
	rep   RescanReport
	lost  bool // it passed over something (noteSettled)
}

func settledKeys(ans analyzers, kinds []string) string {
	var b strings.Builder
	for i := range ans.list {
		for _, k := range kinds {
			b.WriteString(ans.key(i, k))
			b.WriteByte('\n')
		}
		b.WriteString(ans.keys[i] + consultedSep + ans.asks[i])
		b.WriteByte('\n')
	}
	return b.String()
}

func (s *rescanSettled) matches(gen Generation, genOK bool, news News, ans analyzers) (rep RescanReport, lost, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !genOK || !s.ok || s.gen != gen || s.news.Rescan != news.Rescan || s.keys != settledKeys(ans, s.kinds) {
		return rep, false, false
	}
	return s.rep, s.lost, true
}

func (s *rescanSettled) set(gen Generation, genOK bool, news News, ans analyzers, kinds []string, rep RescanReport, lost bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ok, s.gen, s.news, s.kinds, s.rep, s.lost = genOK, gen, news, kinds, rep, lost
	s.keys = settledKeys(ans, kinds)
}
