package reassemble

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/W-Floyd/go-reassemble/internal/chunktree"
)

// provisionalNote holds "TARGET RECIPE" (hex) for each provisional recipe: stored, never
// built from, until a full build through it proves it. Noted before the recipe is stored,
// and the object's bytes are kept as a blob before it too, so an ingest cut short leaves
// a note without a recipe (dropped by the next proof pass), never a recipe without bytes.
const provisionalNote = "provisional"

// provenGroupsNote is the namespace, of a provisional object's identity hash and its
// recipe's ID (hex) after it, of the runs "FIRST-END" of its range table's groups that ranges
// built through the recipe have proven (checkedRange): all of them prove it.
const provenGroupsNote = "proven-groups "

// forProofNote is the namespace, of a provisional object's identity hash (hex) after it, that
// says its bytes were not stored before they were kept for the proof: proven, they are
// destroyed, where bytes the store had go to trash.
const forProofNote = "kept-for-proof "

// DefaultProofHold bounds the bytes of objects kept for their provisional recipes' proofs.
const DefaultProofHold = 64 << 30

// WithProofHold sets the bytes ingest may keep for provisional recipes' proofs
// (DefaultProofHold); 0 has every proposal proven as ingest makes it.
func WithProofHold(n int64) Option { return func(a *Archive) { a.SetProofHold(n) } }

// SetProofHold changes WithProofHold's bytes while the archive is in use. Lowered, what is
// kept stays until it is proven, and no more is kept till it fits. Raised from 0, an ingest
// already begun leaves its provisional recipes to Prove or an alias pass.
func (a *Archive) SetProofHold(n int64) { a.proofHold.Store(n) }

// loadProvisional reads the notes once, and what their objects hold. Another archive of the
// store may since have settled some and added others: unproven asks the store.
func (a *Archive) loadProvisional() error {
	a.provMu.Lock()
	defer a.provMu.Unlock()
	if a.prov != nil {
		return nil
	}
	return a.readProvisional()
}

// readProvisional adds to a.prov what is noted and not in it; provMu is held.
func (a *Archive) readProvisional() error {
	vals, err := a.store.Note(provisionalNote)
	if err != nil {
		return err
	}
	prov := map[Hash]Hash{}
	var held int64
	for _, v := range vals {
		t, r, ok := strings.Cut(v, " ")
		th, err1 := ParseHash(t)
		rh, err2 := ParseHash(r)
		if !ok || err1 != nil || err2 != nil {
			return fmt.Errorf("reassemble: provisional note %q", v)
		}
		if _, ok := a.prov[th]; ok {
			continue
		}
		prov[th] = rh
		if n, err := a.store.BlobSize(th); err == nil {
			held += n
		}
	}
	if a.prov == nil {
		a.prov = prov
	} else {
		maps.Copy(a.prov, prov)
	}
	a.provHeld.Add(held)
	return nil
}

// provisionalOf is the provisional recipe for h, if any. One not noted is given too: another
// archive settled it, and proving it again does no harm, or a batch under way stores it
// again, and passed over it would stay unproven.
func (a *Archive) provisionalOf(h Hash) (*Recipe, error) {
	if err := a.loadProvisional(); err != nil {
		return nil, err
	}
	a.provMu.Lock()
	id, ok := a.prov[h]
	a.provMu.Unlock()
	if !ok {
		return nil, nil
	}
	rs, err := a.store.Recipes(h)
	if err != nil {
		return nil, err
	}
	for _, r := range rs {
		if rid, err := r.ID(); err == nil && rid == id {
			return r, nil
		}
	}
	return nil, nil
}

// isProvisional says whether r is a provisional recipe, which plans take only while its
// object's bytes are kept, comparing with them (execProvisional). blob is as unproven's.
func (a *Archive) isProvisional(r *Recipe, blob bool) bool {
	if a.loadProvisional() != nil {
		return true // unknown: treated as unproven
	}
	a.provMu.Lock()
	_, ok := a.prov[r.Target.ID]
	a.provMu.Unlock()
	if !ok && !blob {
		return false
	}
	id, err := r.ID()
	return err != nil || a.unproven(r.Target.ID, id, blob)
}

// unproven says whether h's recipe id is provisional, by the store's note: a.prov only saves
// asking. blob is whether h may be stored as one, as every object with a provisional recipe
// is: the bytes go in the commit the note does.
func (a *Archive) unproven(h, id Hash, blob bool) bool {
	if a.loadProvisional() != nil {
		return true
	}
	a.provMu.Lock()
	was, ok := a.prov[h]
	a.provMu.Unlock()
	if !blob && !(ok && was == id) {
		return false
	}
	noted, err := a.noted(h, id)
	return noted || err != nil
}

// noted reports whether h's recipe id is noted provisional.
func (a *Archive) noted(h, id Hash) (bool, error) {
	v := provisionalValue(h, id)
	if nc, ok := a.store.(NoteChecker); ok {
		return nc.HasNote(provisionalNote, v)
	}
	vals, err := a.store.Note(provisionalNote)
	return slices.Contains(vals, v), err
}

// reserveHold takes n bytes of the proof hold, if they fit.
func (a *Archive) reserveHold(n int64) bool {
	if a.proofHold.Load() <= 0 || a.loadProvisional() != nil {
		return false
	}
	if a.provHeld.Add(n) > a.proofHold.Load() {
		a.provHeld.Add(-n)
		return false
	}
	return true
}

func (a *Archive) releaseHold(n int64) { a.provHeld.Add(-n) }

// provisionalSizes is every provisional recipe's object, with its size, taken out of sizes.
func (a *Archive) provisionalSizes(sizes map[Hash]int64) (map[Hash]int64, error) {
	if err := a.loadProvisional(); err != nil {
		return nil, err
	}
	a.provMu.Lock()
	hs := make([]Hash, 0, len(a.prov))
	for h := range a.prov {
		hs = append(hs, h)
	}
	a.provMu.Unlock()
	out := map[Hash]int64{}
	for _, h := range hs {
		n, ok := sizes[h]
		if ok {
			delete(sizes, h)
		} else {
			var err error
			if n, err = a.Size(h); errors.Is(err, ErrNotFound) {
				continue // gone since the note
			} else if err != nil {
				return nil, err
			}
		}
		out[h] = n
	}
	return out, nil
}

// provisionalIn removes from sizes the objects with provisional recipes, and returns them.
func (a *Archive) provisionalIn(sizes map[Hash]int64) (map[Hash]int64, error) {
	if err := a.loadProvisional(); err != nil {
		return nil, err
	}
	a.provMu.Lock()
	defer a.provMu.Unlock()
	out := map[Hash]int64{}
	for h := range a.prov {
		if n, ok := sizes[h]; ok {
			out[h] = n
			delete(sizes, h)
		}
	}
	return out, nil
}

func provisionalValue(target, id Hash) string { return target.String() + " " + id.String() }

// holdSource stores rec provisional, with src, d's bytes, kept as a blob beside it.
func (a *Archive) holdSource(src *source, d Digests, rec *Recipe, hint Hint, depth int, s *session) (Digests, *source, error) {
	if err := a.loadProvisional(); err != nil {
		return d, nil, err
	}
	id, err := rec.ID()
	if err != nil {
		return d, nil, err
	}
	// Against settle: proven between this note and these bytes, it would delete the bytes
	// under a note that outlives them, leaving a recipe neither provable nor built.
	unlock := a.objLocks.lock(d.ID)
	a.provMu.Lock()
	_, held := a.prov[d.ID]
	a.provMu.Unlock()
	if held {
		// An identical object analyzed alongside is held already, for this recipe or
		// another: one provisional recipe an object, or proving one would leave the
		// other's note without the bytes it is checked against. The first's settle
		// releases one hold, and these bytes: stored after it, nothing would.
		err := a.storeBytes(src, d)
		unlock()
		a.releaseHold(d.Size)
		if err != nil {
			return d, nil, err
		}
		return a.recordSource(d, hint, depth, s) // observed with its twin's recipe
	}
	err = a.storeHeld(src, d, rec, id)
	unlock()
	if err != nil {
		return d, nil, err
	}
	// Observed already, with its recipe, as provisional (decompose).
	if hint.Synthetic {
		if err := a.markSynthetic(d.ID); err != nil {
			return d, nil, err
		}
	}
	s.idle.addProof(d, hint.Synthetic) // WithIngestProofs
	return d, nil, a.record(s, hint, d.ID)
}

// storeHeld stores rec provisional, its note first, with d's bytes kept: holdSource's
// writes, under its object's lock.
func (a *Archive) storeHeld(src *source, d Digests, rec *Recipe, id Hash) error {
	if err := a.store.AddNote(provisionalNote, []string{provisionalValue(d.ID, id)}); err != nil {
		return err
	}
	ns := forProofNote + d.ID.String()
	if _, err := a.store.BlobSize(d.ID); err == nil {
		err = a.store.DeleteNote(ns, "yes") // of a proof cut short
		if err != nil {
			return err
		}
	} else if !errors.Is(err, ErrNotFound) {
		return err
	} else if err := a.store.AddNote(ns, []string{"yes"}); err != nil {
		return err
	}
	if err := a.storeBytes(src, d); err != nil {
		return err
	}
	a.provMu.Lock()
	a.prov[d.ID] = id
	a.provMu.Unlock()
	_, err := a.putRecipe(rec)
	return err
}

// settle ends rec's provisional state: proven, its object's kept bytes go (unless
// WithKeepBlobs); disproven, the recipe goes and the bytes stay.
func (a *Archive) settle(rec *Recipe, proven bool, why error) (Event, error) {
	var ev Event
	h := rec.Target.ID
	var b Blob
	if proven {
		if b = a.openToRetain(h, ""); b != nil {
			defer b.Close()
		}
	}
	if err := a.settleLocked(rec, proven, why, &ev); err != nil {
		return nil, err
	}
	if p, ok := ev.(Proven); ok && b != nil && p.Released+p.Trashed > 0 {
		if err := a.retain(context.Background(), h, b.Size(), "", b); err != nil {
			return nil, err
		}
	}
	a.observe(ev)
	return ev, nil
}

// settleLocked is settle under the object's lock, ev what it did.
func (a *Archive) settleLocked(rec *Recipe, proven bool, why error, ev *Event) error {
	id, err := rec.ID()
	if err != nil {
		return err
	}
	h := rec.Target.ID
	unlock := a.objLocks.lock(h) // against holdSource
	defer unlock()
	a.provMu.Lock()
	_, counted := a.prov[h] // in provHeld: not if another archive stored it
	a.provMu.Unlock()
	size, _ := a.store.BlobSize(h)
	forProof, err := a.store.Note(forProofNote + h.String())
	if err != nil {
		return err
	}
	var twin *Hash
	if proven {
		p := Proven{ID: h, Recipe: rec.Op}
		del := deletion{blob: true, why: ReasonDecomposed, proven: true, forProof: len(forProof) > 0}
		if a.work == nil && !a.uncommitted() && !a.keepBlobs && size > 0 {
			x, ok, err := a.checkAhead(del.check(context.Background(), h), h)
			if err != nil {
				return err
			}
			if ok {
				del.ahead = x
			}
		}
		// Before its bytes go: a plan made between would have neither them nor the recipe.
		a.provMu.Lock()
		was, noted := a.prov[h]
		delete(a.prov, h)
		a.provMu.Unlock()
		if err := a.batch(func(a *Archive) error {
			p.Released, p.Trashed = 0, 0
			if err := a.store.DeleteNote(provisionalNote, provisionalValue(h, id)); err != nil {
				return err
			}
			var err error
			if twin, err = a.otherProvisional(h, id); err != nil {
				return err
			}
			if twin != nil {
				a.logf("%s: %s proven, but keeping the blob: another recipe is yet to be", h, rec.Op)
				return nil
			}
			if a.keepBlobs || size <= 0 {
				return nil
			}
			if kept, err := a.keepWindowed(context.Background(), h); err != nil || kept {
				return err
			}
			// Since the proof was planned, what it read may have become a delta of h.
			freed, err := a.free(context.Background(), h, del)
			if err != nil {
				return err
			}
			if !freed {
				a.logf("%s: %s proven, but keeping the blob: it does not build without it", h, rec.Op)
				return nil
			}
			if len(forProof) > 0 {
				p.Released = size
			} else {
				p.Trashed = size
			}
			return nil
		}); err != nil {
			if noted {
				a.provMu.Lock()
				a.prov[h] = was
				a.provMu.Unlock()
			}
			return err
		}
		*ev = p
	} else {
		*ev = Disproven{ID: h, Recipe: rec.Op, Err: why}
		a.logf("%s: provisional %s disproven, kept as it is: %v", h, rec.Op, why)
		if err := a.store.TrashRecipe(h, id, ReasonDisproven); err != nil {
			return err
		}
		if err := a.store.DeleteNote(provisionalNote, provisionalValue(h, id)); err != nil {
			return err
		}
		if twin, err = a.otherProvisional(h, id); err != nil {
			return err
		}
		if twin == nil && !a.keepBlobs && size > 0 { // kept past another's proof, for this one
			if err := a.batch(func(a *Archive) error {
				_, err := a.free(context.Background(), h, deletion{blob: true, why: ReasonDecomposed, forProof: len(forProof) > 0})
				return err
			}); err != nil {
				return err
			}
		}
	}
	if twin != nil { // the bytes, and why they are kept, are its now
		forProof = nil
	}
	for _, v := range forProof {
		if err := a.store.DeleteNote(forProofNote+h.String(), v); err != nil {
			return err
		}
	}
	for _, ns := range []string{provenGroupsOf(h, id), provenGroupsNote + h.String()} { // the second as once recorded
		runs, err := a.store.Note(ns)
		if err != nil {
			return err
		}
		for _, r := range runs {
			if err := a.store.DeleteNote(ns, r); err != nil {
				return err
			}
		}
	}
	a.provMu.Lock()
	delete(a.provRuns, id)
	delete(a.prov, h)
	if twin != nil && a.prov != nil {
		a.prov[h] = *twin
	}
	a.provMu.Unlock()
	switch {
	case twin == nil && counted:
		a.releaseHold(rec.Target.Size) // its blob may be gone, settled by another archive
	case twin != nil && !counted:
		a.provHeld.Add(size)
	}
	return nil
}

// otherProvisional is a provisional recipe of h's other than id, if any: two processes
// ingesting h at once may each have stored one, both to be checked against the bytes kept.
func (a *Archive) otherProvisional(h, id Hash) (*Hash, error) {
	rs, err := a.store.Recipes(h)
	if err != nil {
		return nil, err
	}
	for _, r := range rs {
		x, err := r.ID()
		if err != nil {
			return nil, err
		}
		if x == id {
			continue
		}
		if noted, err := a.noted(h, x); err != nil {
			return nil, err
		} else if noted {
			return &x, nil
		}
	}
	return nil, nil
}

func provenGroupsOf(h, id Hash) string { return provenGroupsNote + h.String() + " " + id.String() }

// proveGroup records group g of n, an object with a provisional recipe, as proven by a range
// built through it, and settles the recipe once every group is.
func (a *Archive) proveGroup(n *node, g int64) error {
	id, err := n.recipeID()
	if err != nil {
		return err
	}
	ns := provenGroupsOf(n.hash, id)
	a.provMu.Lock()
	defer a.provMu.Unlock()
	if a.provRuns == nil {
		a.provRuns = map[Hash][][2]int64{}
	}
	runs, ok := a.provRuns[id]
	if !ok {
		vals, err := a.store.Note(ns)
		if err != nil {
			return err
		}
		for _, v := range vals {
			var r [2]int64
			if _, err := fmt.Sscanf(v, "%d-%d", &r[0], &r[1]); err != nil {
				return fmt.Errorf("reassemble: %s note %q", ns, v)
			}
			runs = append(runs, r)
		}
		runs = mergeRuns(runs)
	}
	merged := mergeRuns(append(slices.Clone(runs), [2]int64{g, g + 1}))
	if !slices.Equal(merged, runs) {
		// Written before it is forgotten: a run lost to a crash is proven again, never assumed.
		for _, r := range merged {
			if !slices.Contains(runs, r) {
				if err := a.store.AddNote(ns, []string{fmt.Sprintf("%d-%d", r[0], r[1])}); err != nil {
					return err
				}
			}
		}
		for _, r := range runs {
			if !slices.Contains(merged, r) {
				if err := a.store.DeleteNote(ns, fmt.Sprintf("%d-%d", r[0], r[1])); err != nil {
					return err
				}
			}
		}
	}
	a.provRuns[id] = merged
	if len(merged) != 1 || merged[0] != [2]int64{0, chunktree.Groups(n.size)} {
		return nil
	}
	a.provMu.Unlock()
	defer a.provMu.Lock()
	_, err = a.settle(n.recipe, true, nil)
	return err
}

// mergeRuns sorts half-open runs and joins those that touch.
func mergeRuns(runs [][2]int64) [][2]int64 {
	slices.SortFunc(runs, func(x, y [2]int64) int { return int(x[0] - y[0]) })
	var out [][2]int64
	for _, r := range runs {
		if k := len(out) - 1; k >= 0 && r[0] <= out[k][1] {
			out[k][1] = max(out[k][1], r[1])
			continue
		}
		out = append(out, r)
	}
	return out
}

// ProveReport counts provisional recipes settled.
type ProveReport struct {
	Proven, Disproven int
	Released          int64 // bytes kept only for the proven ones, destroyed
	Trashed           int64 // bytes the store had of them before, moved to trash
	Elapsed           time.Duration
}

func (r *ProveReport) add(a aliasResult) {
	if a.proven {
		r.Proven++
		r.Released += a.released
		r.Trashed += a.trashed
	}
	if a.disproven {
		r.Disproven++
	}
}

// Prove builds each provisional recipe and settles it, taking the aliases the store lacks
// from the same build, so it costs about what the alias step would have spent building
// those objects anyway.
//
// It is background work, like Aliases: nothing waits on it, and it only decides when the
// bytes kept for provisional recipes (Stats.ProvisionalHeld) are released. An ingest proves
// its own on idle cores (WithIngestProofs, on by default), so it is left what an ingest
// without them, or cut short, stored; run it when the machine is otherwise idle, as the
// CLI's compact does. The alias passes (Aliases, AliasesFrom) prove what they reach, and so
// does every whole read of an object (Build, Open, Verify) and ranges covering every group
// of one.
func (a *Archive) Prove(ctx context.Context) (ProveReport, error) {
	defer a.writing()()
	start := time.Now()
	ctx, t := a.countTask(ctx, "prove", "provisional", "objects", 0)
	defer t.End()
	if err := a.loadProvisional(); err != nil {
		return ProveReport{}, err
	}
	a.provMu.Lock()
	if err := a.readProvisional(); err != nil { // what others stored since
		a.provMu.Unlock()
		return ProveReport{}, err
	}
	sizes := map[Hash]int64{}
	var gone []Hash
	for h := range a.prov {
		sizes[h] = 0
	}
	a.provMu.Unlock()
	t.Set(0, int64(len(sizes)))
	ctx = context.WithValue(ctx, countKey{}, t)
	for h := range sizes {
		rec, err := a.provisionalOf(h)
		if err != nil {
			return ProveReport{}, err
		}
		if rec == nil {
			gone = append(gone, h)
			delete(sizes, h)
			t.Add(1)
			continue
		}
		sizes[h] = rec.Target.Size
	}
	// A note left by an ingest cut short before its recipe was stored.
	for _, h := range gone {
		a.provMu.Lock()
		id := a.prov[h]
		a.provMu.Unlock()
		if noted, err := a.noted(h, id); err != nil {
			return ProveReport{}, err
		} else if !noted { // settled by another archive, or of an ingest under way
			continue
		}
		a.provMu.Lock()
		delete(a.prov, h)
		a.provMu.Unlock()
		if err := a.store.DeleteNote(provisionalNote, provisionalValue(h, id)); err != nil {
			return ProveReport{}, err
		}
	}
	syn, err := a.syntheticSet()
	if err != nil {
		return ProveReport{}, err
	}
	kinds, _, err := a.aliasKinds()
	if err != nil {
		return ProveReport{}, err
	}
	rep, err := a.aliasPass(ctx, "proving", sizes, nil, func(h Hash) []DigestKind {
		if syn[h] {
			return nil
		}
		return kinds
	})
	rep.Proofs.Elapsed = time.Since(start)
	return rep.Proofs, err
}

// errDiverged stops a provisional build at the first chunk unlike the kept bytes.
var errDiverged = errors.New("reassemble: differs from the bytes kept for it")

// execProvisional builds n through its provisional recipe, each chunk compared with the bytes
// kept for it before it is passed on. Built whole and alike, with n's identity, the recipe is
// proven and the bytes go; unlike, or failing, the rest is served from them and the recipe is
// dropped, if they are still n's: if not, the recipe is judged by n's identity alone, and what
// is written is n's bytes only if no error is returned. A reader stopping early settles
// nothing.
func (a *Archive) execProvisional(ctx context.Context, n *node, w io.Writer, mode digestMode) (Digests, error) {
	plain := *n
	plain.provisional, plain.fixed = false, true
	kept, err := a.store.OpenBlob(n.hash)
	if errors.Is(err, ErrNotFound) { // settled since it was planned: proven
		plain.fixed = false
		return a.exec(ctx, &plain, w, mode)
	}
	if err != nil {
		return Digests{}, err
	}
	defer kept.Close()
	var dg digestWriter = &sizeWriter{}
	if mode == digestID {
		dg = a.newDigester(-1)
	}
	kw := &keptWriter{out: io.MultiWriter(w, dg), kept: kept}
	d, err := a.exec(ctx, &plain, kw, digestID)
	if kw.werr != nil { // the reader's failure, not the recipe's
		return Digests{}, kw.werr
	}
	if ctx.Err() != nil {
		return Digests{}, ctx.Err()
	}
	if err == nil && kw.off == n.size {
		err = built(n, d)
		if err != nil { // alike, so the kept bytes are not n's: neither is trusted
			return Digests{}, err
		}
		if _, serr := a.settle(n.recipe, true, nil); serr != nil {
			return Digests{}, serr
		}
		return dg.Sum(), nil
	}
	if err == nil {
		err = fmt.Errorf("built %d bytes, want %d", kw.off, n.size)
	}
	// Unlike, either may be wrong: the bytes may have changed on disk since they were kept.
	if good, _, cerr := a.checkBlob(ctx, n.hash); ctx.Err() != nil {
		return Digests{}, ctx.Err()
	} else if cerr != nil || !good {
		if cerr == nil {
			cerr = errors.New("they have changed")
		}
		a.logf("%s: the bytes kept for %s cannot judge it: %v", n.hash, n.recipe.Op, cerr)
		sw := &skipWriter{out: kw.out, skip: kw.off}
		d, err := a.exec(ctx, &plain, sw, digestID)
		if err == nil {
			err = built(n, d)
		}
		if err != nil {
			return Digests{}, fmt.Errorf("%w; the bytes kept for it are no use: %w", err, cerr)
		}
		if _, serr := a.settle(n.recipe, true, nil); serr != nil {
			return Digests{}, serr
		}
		return dg.Sum(), nil
	}
	if _, cerr := io.Copy(kw.out, io.NewSectionReader(kept, kw.off, n.size-kw.off)); cerr != nil {
		return Digests{}, cerr
	}
	if a.inconclusive(ctx, n.recipe, err) {
		return dg.Sum(), nil
	}
	if _, serr := a.settle(n.recipe, false, err); serr != nil {
		return Digests{}, serr
	}
	return dg.Sum(), nil
}

// keptWriter passes on what is written while it matches kept from the start, and stops at
// the first write that does not.
type keptWriter struct {
	out  io.Writer
	kept io.ReaderAt
	off  int64 // matched and passed on
	buf  []byte
	werr error // out's
}

func (k *keptWriter) Write(p []byte) (int, error) {
	if cap(k.buf) < len(p) {
		k.buf = make([]byte, len(p))
	}
	b := k.buf[:len(p)]
	if n, _ := k.kept.ReadAt(b, k.off); n != len(p) || !bytes.Equal(b, p) {
		return 0, errDiverged
	}
	if _, err := k.out.Write(p); err != nil {
		k.werr = err
		return 0, err
	}
	k.off += int64(len(p))
	return len(p), nil
}

// skipWriter passes on what is written past the first skip bytes.
type skipWriter struct {
	out  io.Writer
	skip int64
}

func (s *skipWriter) Write(p []byte) (int, error) {
	k := min(s.skip, int64(len(p)))
	s.skip -= k
	if int(k) == len(p) {
		return len(p), nil
	}
	n, err := s.out.Write(p[k:])
	return int(k) + n, err
}

// objLocks orders work on one object that must not interleave, by its hash.
type objLocks struct {
	mu sync.Mutex
	m  map[Hash]*objLock
}

type objLock struct {
	mu    sync.Mutex
	users int
}

// lock locks h, and returns what unlocks it.
func (l *objLocks) lock(h Hash) func() {
	l.mu.Lock()
	if l.m == nil {
		l.m = map[Hash]*objLock{}
	}
	e := l.m[h]
	if e == nil {
		e = &objLock{}
		l.m[h] = e
	}
	e.users++
	l.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		l.mu.Lock()
		if e.users--; e.users == 0 {
			delete(l.m, h)
		}
		l.mu.Unlock()
	}
}
