package reassemble

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// provisionalNote holds "TARGET RECIPE" (hex) for each provisional recipe: stored, never
// built from, until a full build through it proves it. Noted before the recipe is stored,
// and the object's bytes are kept as a blob before it too, so an ingest cut short leaves
// a note without a recipe (dropped by the next proof pass), never a recipe without bytes.
const provisionalNote = "provisional"

// DefaultProofHold bounds the bytes of objects kept for their provisional recipes' proofs.
const DefaultProofHold = 64 << 30

// WithProofHold sets the bytes ingest may keep for provisional recipes' proofs
// (DefaultProofHold); 0 has every proposal proven as ingest makes it.
func WithProofHold(n int64) Option { return func(a *Archive) { a.proofHold = n } }

// loadProvisional reads the notes once, and what their objects hold.
func (a *Archive) loadProvisional() error {
	a.provMu.Lock()
	defer a.provMu.Unlock()
	if a.prov != nil {
		return nil
	}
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
		prov[th] = rh
		if n, err := a.store.BlobSize(th); err == nil {
			held += n
		}
	}
	a.prov = prov
	a.provHeld.Add(held)
	return nil
}

// provisionalOf is the provisional recipe for h, if any.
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

// isProvisional says whether r is a provisional recipe, which plans skip.
func (a *Archive) isProvisional(r *Recipe) bool {
	if a.loadProvisional() != nil {
		return true // unknown: not built from
	}
	a.provMu.Lock()
	id, ok := a.prov[r.Target.ID]
	a.provMu.Unlock()
	if !ok {
		return false
	}
	rid, err := r.ID()
	return err != nil || rid == id
}

// reserveHold takes n bytes of the proof hold, if they fit.
func (a *Archive) reserveHold(n int64) bool {
	if a.proofHold <= 0 || a.loadProvisional() != nil {
		return false
	}
	if a.provHeld.Add(n) > a.proofHold {
		a.provHeld.Add(-n)
		return false
	}
	return true
}

func (a *Archive) releaseHold(n int64) { a.provHeld.Add(-n) }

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
	if err := a.store.AddNote(provisionalNote, []string{provisionalValue(d.ID, id)}); err != nil {
		return d, nil, err
	}
	if err := a.adopt(src, d); err != nil {
		return d, nil, err
	}
	if err := a.recordHead(src, d); err != nil {
		return d, nil, err
	}
	a.provMu.Lock()
	a.prov[d.ID] = id
	a.provMu.Unlock()
	if _, err := a.putRecipe(rec); err != nil {
		return d, nil, err
	}
	a.observe(Stored{ID: d.ID, Size: d.Size, Path: hint.Path})
	if hint.Synthetic {
		if err := a.markSynthetic(d.ID); err != nil {
			return d, nil, err
		}
	} else if depth > 0 { // proven there, on idle cores, if the ingest takes aliases
		s.aliases.add(d, nil, nil)
	}
	return d, nil, a.record(s, hint, d.ID)
}

// settle ends rec's provisional state: proven, its object's kept bytes go (unless
// WithKeepBlobs); disproven, the recipe goes and the bytes stay.
func (a *Archive) settle(rec *Recipe, proven bool, why error) error {
	id, err := rec.ID()
	if err != nil {
		return err
	}
	h := rec.Target.ID
	size, _ := a.store.BlobSize(h)
	if proven {
		if err := a.store.DeleteNote(provisionalNote, provisionalValue(h, id)); err != nil {
			return err
		}
		if !a.keepBlobs && size > 0 {
			if err := a.store.DeleteBlob(h); err != nil {
				return err
			}
		}
	} else {
		a.logf("%s: provisional %s disproven, kept as it is: %v", h, rec.Op, why)
		if err := a.store.DeleteRecipe(h, id); err != nil {
			return err
		}
		if err := a.store.DeleteNote(provisionalNote, provisionalValue(h, id)); err != nil {
			return err
		}
	}
	a.provMu.Lock()
	delete(a.prov, h)
	a.provMu.Unlock()
	a.releaseHold(size)
	return nil
}

// Prove builds each provisional recipe and settles it, taking the aliases the store lacks
// from the same build; the alias passes prove them too.
func (a *Archive) Prove(ctx context.Context) (AliasReport, error) {
	if err := a.loadProvisional(); err != nil {
		return AliasReport{}, err
	}
	a.provMu.Lock()
	sizes := map[Hash]int64{}
	var gone []Hash
	for h := range a.prov {
		sizes[h] = 0
	}
	a.provMu.Unlock()
	for h := range sizes {
		rec, err := a.provisionalOf(h)
		if err != nil {
			return AliasReport{}, err
		}
		if rec == nil {
			gone = append(gone, h)
			delete(sizes, h)
			continue
		}
		sizes[h] = rec.Target.Size
	}
	// A note left by an ingest cut short before its recipe was stored.
	for _, h := range gone {
		a.provMu.Lock()
		id := a.prov[h]
		delete(a.prov, h)
		a.provMu.Unlock()
		if err := a.store.DeleteNote(provisionalNote, provisionalValue(h, id)); err != nil {
			return AliasReport{}, err
		}
	}
	return a.aliases(ctx, sizes, nil, false)
}

// errDiverged stops a provisional build at the first chunk unlike the kept bytes.
var errDiverged = errors.New("reassemble: differs from the bytes kept for it")

// execProvisional builds n through its provisional recipe, each chunk compared with the bytes
// kept for it before it is passed on: what is written is always n's bytes. Built whole and
// alike, with n's identity, the recipe is proven and the bytes go; unlike, or failing, the
// rest is served from them and the recipe is dropped. A reader stopping early settles
// nothing.
func (a *Archive) execProvisional(ctx context.Context, n *node, w io.Writer, mode digestMode) (Digests, error) {
	plain := *n
	plain.provisional = false
	kept, err := a.store.OpenBlob(n.hash)
	if errors.Is(err, ErrNotFound) { // settled since it was planned: proven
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
		if serr := a.settle(n.recipe, true, nil); serr != nil {
			return Digests{}, serr
		}
		return dg.Sum(), nil
	}
	if err == nil {
		err = fmt.Errorf("built %d bytes, want %d", kw.off, n.size)
	}
	if _, cerr := io.Copy(kw.out, io.NewSectionReader(kept, kw.off, n.size-kw.off)); cerr != nil {
		return Digests{}, cerr
	}
	if serr := a.settle(n.recipe, false, err); serr != nil {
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
