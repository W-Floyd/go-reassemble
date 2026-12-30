package reassemble

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Overlayer is an Analyzer of a format that carries a span of a file, which a set of such
// parts makes up, each saying where its own goes: an Android sparse image split to be flashed.
// It lists one member, the span. Ingest, or Rescan, lays the spans of a set out as that file,
// zeros where there is none, if an analyzer then decomposes it.
type Overlayer interface {
	Analyzer
	// Overlay returns where the span r carries goes, r being a file of size bytes called name
	// that it decomposed. It reads little of r.
	Overlay(r io.ReaderAt, size int64, name string) (Overlay, error)
}

// Overlay is where a part's span goes.
type Overlay struct {
	Name  string // the path of the file it is of
	At    int64
	Whole int64 // that file's size
}

// overlaidBy starts the triedJoin keys of overlaid sets.
const overlaidBy = "overlay@1"

const (
	// triedOverlay is the hint kind a container's numbered parts are recorded under, on it, once
	// read: overlayAsked of them, and the key of the set they make, or notOverlaid.
	triedOverlay = "#overlay"
	notOverlaid  = "-"
)

// gapPart stands for n zero bytes among a joinSet's parts.
func gapPart(n int64) Digests { return Digests{Size: n} }

func isGap(d Digests) bool { return d.ID == Hash{} }

// overlayPart splits the name of a numbered part, X.0, into the stem X and the number.
func overlayPart(p string) (stem string, n int, ok bool) {
	ext := path.Ext(p)
	if len(ext) < 2 {
		return "", 0, false
	}
	n, err := strconv.Atoi(ext[1:])
	if err != nil || n < 0 || strconv.Itoa(n) != ext[1:] {
		return "", 0, false
	}
	return p[:len(p)-len(ext)], n, true
}

// numberedParts are the parts of one stem a container lists, from 0 on, that the Overlayer i of the
// analyzers decomposed.
type numberedParts struct {
	i     int
	c     Hash
	stem  string
	spans []Digests // what each carries
	files []Digests // each, decoded
	asked string    // overlayAsked
}

// overlaySets finds the sets of spans not yet tried that make up a file, from firsts, the
// objects recorded at each path numbered 0. A set is what one container holds: releases call
// their parts the same, and a container is known to be whole, where of loose files the last
// may be missing with nothing to show it. The parts are numbered without a gap, declare one
// size, and their spans follow each other.
//
// Only a container not asked before has its parts read, and it is recorded at once: cut short, a
// search goes on from there.
func (a *Archive) overlaySets(ctx context.Context, ans analyzers, firsts map[string][]Hash) ([]joinSet, error) {
	var asks []*numberedParts
	total := 0
	for _, p := range slices.Sorted(maps.Keys(firsts)) {
		of := map[Hash]bool{}
		for _, h := range firsts[p] {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			i, _, err := a.spanOf(ans, h)
			if err != nil {
				return nil, err
			}
			if i < 0 {
				continue
			}
			cs, err := a.containersOf(h)
			if err != nil {
				return nil, err
			}
			for _, c := range cs {
				if of[c] {
					continue
				}
				of[c] = true
				ps, err := a.numberedParts(ans, i, c, p)
				if err != nil {
					return nil, err
				}
				if ps == nil {
					continue
				}
				if done, err := a.overlayDone(ans, ps); err != nil {
					return nil, err
				} else if !done {
					asks = append(asks, ps)
					total += len(ps.files)
				}
			}
		}
	}
	if total == 0 {
		return nil, nil
	}
	tctx, t := a.countTask(ctx, "finding", "split images", "parts", int64(total))
	defer t.End()
	next := countSteps(tctx, total)
	var out []joinSet
	seen := map[string]bool{}
	for _, ps := range asks {
		left := len(ps.files)
		j, ok, err := a.overlaySet(func() context.Context { left--; return next() }, ans, ps)
		if err != nil {
			return nil, err
		}
		for ; left > 0; left-- { // not looked at, those before making no file
			next()
		}
		if !ok || seen[j.key] {
			continue
		}
		seen[j.key] = true
		if tried, err := a.overlayTried(ans, j.parts[0].ID, j.key); err != nil {
			return nil, err
		} else if !tried {
			out = append(out, j)
		}
	}
	next()
	return out, nil
}

// overlayTried is whether the set of key, whose first span is first, was joined, or could not be by
// the analyzers there are.
func (a *Archive) overlayTried(ans analyzers, first Hash, key string) (bool, error) {
	tried, err := a.store.Tried(first, triedJoin)
	return slices.Contains(tried, key) || slices.Contains(tried, failedKey(ans, key)), err
}

// failedKey is recorded of an overlaid set that no analyzer of ans decomposes: it is tried again
// once any changes.
func failedKey(ans analyzers, key string) string {
	all := sha256.New()
	for k := range ans.list {
		io.WriteString(all, ans.key(k, "")+"\n")
	}
	return key + " " + hex.EncodeToString(all.Sum(nil)[:16])
}

// overlayDone is whether nothing is left to do of ps, by what was recorded when they were read.
func (a *Archive) overlayDone(ans analyzers, ps *numberedParts) (bool, error) {
	tried, err := a.store.Tried(ps.c, triedOverlay)
	if err != nil {
		return false, err
	}
	for _, k := range tried {
		if key, ok := strings.CutPrefix(k, ps.asked+" "); ok {
			if key == notOverlaid {
				return true, nil
			}
			return a.overlayTried(ans, ps.spans[0].ID, key)
		}
	}
	return false, nil
}

// spanOf is the span h carries, and the index of the Overlayer that decomposed it: -1 if none.
func (a *Archive) spanOf(ans analyzers, h Hash) (int, Digests, error) {
	rs, err := a.store.Recipes(h)
	if err != nil {
		return -1, Digests{}, err
	}
	r := ListedRecipe(rs)
	if r == nil || len(r.Meta.Entries) != 1 {
		return -1, Digests{}, nil
	}
	id, err := ParseOpID(r.Meta.Analyzer)
	if err != nil {
		return -1, Digests{}, nil
	}
	ref := r.Inputs[r.Meta.Entries[0].Input].Ref
	i := slices.IndexFunc(ans.list, func(an Analyzer) bool {
		_, ok := an.(Overlayer)
		return ok && an.ID().Name == id.Name
	})
	if i < 0 || ref == nil || ref.Size == 0 {
		return -1, Digests{}, nil
	}
	return i, Digests{ref.ID, ref.Size}, nil
}

// containersOf is the containers that list h, as it is or encoded.
func (a *Archive) containersOf(h Hash) ([]Hash, error) {
	var out []Hash
	seen := map[Hash]bool{h: true}
	for todo := []Hash{h}; len(todo) > 0; todo = todo[1:] {
		ps, err := a.store.Parents(todo[0])
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			if seen[p] {
				continue
			}
			seen[p] = true
			rs, err := a.store.Recipes(p)
			if err != nil {
				return nil, err
			}
			if slices.ContainsFunc(rs, func(r *Recipe) bool { e, ok := a.reg.Encoded(r); return ok && e == todo[0] }) {
				todo = append(todo, p)
			} else if l := ListMembers(rs); l != nil && slices.ContainsFunc(l.Members, func(m ListedMember) bool { return m.Member == todo[0] }) {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// decodedFile is the file member h is, itself unless it is one encoded.
func (a *Archive) decodedFile(h Hash) (Hash, error) {
	for seen := map[Hash]bool{}; !seen[h]; {
		seen[h] = true
		rs, err := a.store.Recipes(h)
		if err != nil {
			return h, err
		}
		for _, r := range rs {
			if e, ok := a.reg.Encoded(r); ok {
				h = e
				break
			}
		}
	}
	return h, nil
}

// maxOverlays bounds the bytes of Archive.overlays.
const maxOverlays = 4 << 20

// overlayOf is what the Overlayer i of ans says of part d, called name. It is kept: a part may be
// in many containers, each asked again by every search, and the little read of it can take builds
// of far more. A noPartError is lasting; any other is of the read.
func (a *Archive) overlayOf(ctx context.Context, ans analyzers, i int, d Digests, name string) (Overlay, error) {
	key := overlayKey(ans, i, d.ID, name)
	if o, ok := a.overlays.Get(key); ok {
		return o.(Overlay), nil
	}
	r := &joinedReader{ctx: ctx, a: a, parts: []Digests{d}, name: name}
	o, err := ans.list[i].(Overlayer).Overlay(r, d.Size, name)
	if err == nil {
		a.keepOverlay(key, o)
	} else if !r.failed.Load() {
		err = &noPartError{err}
	}
	return o, err
}

// noPartError is an Overlayer's of a part it read.
type noPartError struct{ error }

func overlayKey(ans analyzers, i int, h Hash, name string) string {
	return ans.keys[i] + " " + h.String() + " " + name
}

func (a *Archive) keepOverlay(key string, o Overlay) {
	a.overlays.Put(key, o, int64(len(key)+len(o.Name))+128)
}

// overlayRead keeps what an, i of ans, says of the part obj, whose bytes are at hand. Failing, it is
// asked again.
func (a *Archive) overlayRead(ans analyzers, i int, an Analyzer, obj Object) {
	name := obj.Hint().Path
	if o, err := an.(Overlayer).Overlay(obj, obj.Size(), name); err == nil {
		a.keepOverlay(overlayKey(ans, i, obj.Digests().ID, name), o)
	}
}

// overlaysPart is whether an is an Overlayer, and p a numbered part's path.
func overlaysPart(an Analyzer, p string) bool {
	_, overlays := an.(Overlayer)
	_, _, numbered := overlayPart(p)
	return overlays && numbered
}

// storeSpan stores src, the span d a numbered part carries, as it is. Its container, once all of it
// is stored, joins it to the others (joinSpans), and it is no file of its own: only if that does not
// is it analyzed, at the end of the ingest, or of the rescan's work on the container.
func (a *Archive) storeSpan(src *source, d Digests, hint Hint, s *session) (Digests, *source, error) {
	if err := a.storeBytes(src, d); err != nil {
		return d, nil, err
	}
	a.observe(Stored{ID: d.ID, Size: d.Size, Path: hint.Path})
	s.leaveUntried(opaqueObject{h: d.ID, hint: hint, span: d.Size})
	return d, nil, a.record(s, hint, d.ID)
}

// heldSpan is the hold on a span's bytes, and what lets go of the scratch copy they are read from.
type heldSpan struct {
	c     heldChild
	unpin func()
}

// holdSpan holds src, the bytes of the span d, until joinSpans is done with it, if d is stored but
// not as it is: an earlier file it was joined into may take minutes to build it from. It takes of
// the scratch space the alias workers may (WithAliasPin); without, d is built.
func (a *Archive) holdSpan(src *source, d Digests, s *session, anc *ancestors) error {
	if _, err := a.store.BlobSize(d.ID); !errors.Is(err, ErrNotFound) {
		return err
	}
	from, scratch := a.lasting(src, anc)
	if from == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.spans[d.ID]; ok {
		return nil
	}
	unpin := func() {}
	if scratch != nil {
		if a.aliasPinned.Add(d.Size) > a.aliasPin.Load() || !scratch.pin() {
			a.aliasPinned.Add(-d.Size)
			return nil
		}
		from = pinnedReader{from, scratch}
		unpin = func() { scratch.unpin(); a.aliasPinned.Add(-d.Size) }
	}
	if s.spans == nil {
		s.spans = map[Hash]heldSpan{}
	}
	s.spans[d.ID] = heldSpan{a.hold(d.ID, &source{ReaderAt: from, size: d.Size}, d.Size), unpin}
	return nil
}

// letSpansGo ends holdSpan's hold on those of spans, or all if nil.
func (a *Archive) letSpansGo(s *session, spans []Digests) {
	s.mu.Lock()
	var gone []heldSpan
	if spans == nil {
		gone = slices.Collect(maps.Values(s.spans))
		s.spans = nil
	}
	for _, d := range spans {
		if h, ok := s.spans[d.ID]; ok {
			gone = append(gone, h)
			delete(s.spans, d.ID)
		}
	}
	s.mu.Unlock()
	for _, h := range gone {
		a.release(h.c) // waits for the reads under way
		h.unpin()
	}
}

// pinnedReader reads r while scratch, the copy it reads from, may be: once that is adopted as a
// blob, it no longer may.
type pinnedReader struct {
	r       io.ReaderAt
	scratch *source
}

func (r pinnedReader) ReadAt(p []byte, off int64) (int, error) {
	if !r.scratch.begin() {
		return 0, fmt.Errorf("reassemble: scratch copy: %w", os.ErrClosed)
	}
	defer r.scratch.end()
	return r.r.ReadAt(p, off)
}

// joinSpans joins the sets of spans that the container rec was just stored for holds, as a rescan
// would (overlaySets), but with the spans still stored as they are. anc is the container, and those
// above it. What is not joined is left as it is.
func (a *Archive) joinSpans(ctx context.Context, rec *Recipe, depth int, s *session, anc *ancestors) error {
	if _, ok := a.reg.Op(spliceOp); !ok || !s.retries || depth >= a.maxDepth || rec.Meta == nil {
		return nil
	}
	done := map[string]bool{} // stems
	for _, e := range rec.Meta.Entries {
		stem, n, ok := overlayPart(e.Path)
		if !ok || n != 0 || done[stem] || e.Input < 0 || e.Input >= len(rec.Inputs) || rec.Inputs[e.Input].Ref == nil {
			continue
		}
		done[stem] = true
		if err := a.joinSpansOf(ctx, rec.Target.ID, e.Path, rec.Inputs[e.Input].Ref.ID, depth, s, anc); err != nil {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			a.logf("%s %s: not joined: %v", rec.Target.ID, stem, err)
		}
	}
	return nil
}

// joinSpansOf is joinSpans of the set whose first part is c's member first.
func (a *Archive) joinSpansOf(ctx context.Context, c Hash, first string, member Hash, depth int, s *session, anc *ancestors) error {
	h, err := a.decodedFile(member)
	if err != nil {
		return err
	}
	i, _, err := a.spanOf(s.analyzers, h)
	if err != nil || i < 0 {
		return err
	}
	ps, err := a.numberedParts(s.analyzers, i, c, first)
	if err != nil || ps == nil {
		return err
	}
	defer a.letSpansGo(s, ps.spans)
	if done, err := a.overlayDone(s.analyzers, ps); err != nil || done {
		return err
	}
	fctx, t := a.countTask(ctx, "finding", ps.stem, "parts", int64(len(ps.spans)))
	step, left := countSteps(fctx, len(ps.spans)), len(ps.spans)
	j, ok, err := a.overlaySet(func() context.Context { left--; return step() }, s.analyzers, ps)
	if err == nil {
		for ; left >= 0; left-- { // those not looked at, and the end
			step()
		}
	}
	t.End()
	if err != nil || !ok {
		return err
	}
	if tried, err := a.overlayTried(s.analyzers, j.parts[0].ID, j.key); err != nil || tried {
		return err
	}
	key := j.key
	d, err := a.join(ctx, s.analyzers, j, &RescanReport{}, nil, func(d Digests) error {
		octx, t := a.withTask(ctx, "object", j.path, d.Size)
		defer t.End()
		obj := a.objectOf(octx, s.analyzers, j, d)
		defer obj.close()
		octx, end := partialChild(octx, j.path, d.Size)
		_, err := a.decompose(octx, obj, depth, s, &ancestors{h: d.ID, size: d.Size, up: anc, parts: true})
		if err == nil && obj.readFailures() > 0 {
			err = fmt.Errorf("%s: its parts could not be read", j.path)
		}
		end(d, err)
		return err
	})
	var no *UnjoinableError
	switch {
	case errors.As(err, &no):
		a.logf("%s %s: %v", j.parts[0].ID, j.path, no)
		key = j.failed
	case err != nil:
		return err
	default:
		s.idle.add(d, nil, nil)
		if s.joined != nil {
			s.joined(d.ID)
		}
		for _, p := range j.parts { // no file of its own: a rescan would build it to look into it
			if isGap(p) {
				continue
			}
			if tried, err := a.store.Tried(p.ID, ""); err != nil {
				return err
			} else if len(tried) > 0 {
				continue
			}
			if err := a.store.AddTried(p.ID, "", []string{TriedRaw}); err != nil {
				return err
			}
		}
	}
	return a.store.AddTried(j.parts[0].ID, triedJoin, []string{key})
}

// numberedParts are those of container c whose first is at path first, by the Overlayer i of ans: nil
// if they are no set, which takes no read of them to tell.
func (a *Archive) numberedParts(ans analyzers, i int, c Hash, first string) (*numberedParts, error) {
	stem, _, _ := overlayPart(first)
	no := func(format string, args ...any) (*numberedParts, error) {
		a.logf("%s %s: not joined: "+format, append([]any{c, stem}, args...)...)
		return nil, nil
	}
	rs, err := a.store.Recipes(c)
	if err != nil {
		return nil, err
	}
	l := ListMembers(rs)
	if l == nil {
		return nil, nil
	}
	numbered := map[int]Hash{}
	for _, m := range l.Members {
		s, n, ok := overlayPart(m.Name)
		if !ok || s != stem {
			continue
		}
		if had, twice := numbered[n]; twice && had != m.Member {
			return no("two parts are numbered %d", n)
		}
		numbered[n] = m.Member
	}
	if len(numbered) < 2 {
		return nil, nil
	}
	if len(numbered) > maxParts/2 { // a gap may follow each
		return no("%d parts", len(numbered))
	}
	ps := &numberedParts{i: i, c: c, stem: stem}
	asked := sha256.New()
	io.WriteString(asked, ans.keys[i]+"\n"+stem+"\n")
	for n := range len(numbered) {
		m, ok := numbered[n]
		if !ok {
			return no("no part is numbered %d, of %d", n, len(numbered))
		}
		h, err := a.decodedFile(m)
		if err != nil {
			return nil, err
		}
		by, span, err := a.spanOf(ans, h)
		if err != nil {
			return nil, err
		}
		if by != i {
			return no("part %d is not decomposed as the first is", n)
		}
		size, err := a.Size(h)
		if err != nil {
			return nil, err
		}
		ps.files, ps.spans = append(ps.files, Digests{h, size}), append(ps.spans, span)
		asked.Write(h[:])
		asked.Write(span.ID[:])
	}
	ps.asked = overlaidBy + " " + hex.EncodeToString(asked.Sum(nil)[:16])
	return ps, nil
}

// overlaySet is the set ps make, reading each under the context next gives for it: not ok if they do
// not make up a file. Either is recorded, unless a read failed.
func (a *Archive) overlaySet(next func() context.Context, ans analyzers, ps *numberedParts) (j joinSet, ok bool, err error) {
	record := func(answer string) error {
		return a.store.AddTried(ps.c, triedOverlay, []string{ps.asked + " " + answer})
	}
	no := func(format string, args ...any) (joinSet, bool, error) {
		a.logf("%s %s: not joined: "+format, append([]any{ps.c, ps.stem}, args...)...)
		return joinSet{}, false, record(notOverlaid)
	}
	var whole Overlay
	var parts []Digests
	end := int64(0)
	for n, span := range ps.spans {
		ctx := next()
		if err := ctx.Err(); err != nil {
			return j, false, err
		}
		o, err := a.overlayOf(ctx, ans, ps.i, ps.files[n], ps.stem+"."+strconv.Itoa(n))
		if ctx.Err() != nil {
			return j, false, ctx.Err()
		}
		var lasting *noPartError
		if errors.As(err, &lasting) {
			return no("part %d: %v", n, err)
		} else if err != nil {
			a.logf("%s %s: not joined: part %d: %v", ps.c, ps.stem, n, err)
			return j, false, nil
		}
		if n == 0 {
			whole = o
		}
		switch {
		case o.Whole != whole.Whole:
			return no("part %d is of a file of %d bytes, not %d", n, o.Whole, whole.Whole)
		case n == 0 && o.At != 0:
			return no("the first part starts at %d", o.At)
		case o.At < end || span.Size > o.Whole-o.At:
			return no("part %d has %d bytes from %d on, after %d of %d", n, span.Size, o.At, end, o.Whole)
		case o.At > end:
			parts = append(parts, gapPart(o.At-end))
		}
		parts = append(parts, span)
		end = o.At + span.Size
	}
	if end < whole.Whole {
		parts = append(parts, gapPart(whole.Whole-end))
	}
	set := sha256.New()
	for _, d := range parts {
		set.Write(d.ID[:])
		set.Write(binary.LittleEndian.AppendUint64(nil, uint64(d.Size)))
	}
	key := overlaidBy + " " + hex.EncodeToString(set.Sum(nil)[:16])
	if err := record(key); err != nil {
		return j, false, err
	}
	return joinSet{path: whole.Name, parts: parts, by: ans.list[ps.i], i: ps.i, overlaid: true,
		key: key, failed: failedKey(ans, key)}, true, nil
}

// errNotOverlaid is of spans that no analyzer decomposes laid out as one file.
var errNotOverlaid = errors.New("no analyzer decomposes the file its spans make up")
