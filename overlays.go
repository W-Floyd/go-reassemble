package reassemble

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
)

// Overlayer is an Analyzer of a format that carries a span of a file, which a set of such
// parts makes up, each saying where its own goes: an Android sparse image split to be flashed.
// It lists one member, the span. Rescan lays the spans of a set out as that file, zeros where
// there is none, if an analyzer then decomposes it.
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

// overlaySets finds the sets of spans not yet tried that make up a file, from firsts, the
// objects recorded at each path numbered 0. A set is what one container holds: releases call
// their parts the same, and a container is known to be whole, where of loose files the last
// may be missing with nothing to show it. The parts are numbered without a gap, declare one
// size, and their spans follow each other.
func (a *Archive) overlaySets(next func() context.Context, ans analyzers, firsts map[string][]Hash) ([]joinSet, error) {
	var out []joinSet
	seen := map[string]bool{}
	for _, p := range slices.Sorted(maps.Keys(firsts)) {
		ctx := next()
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
				j, ok, err := a.overlaySet(ctx, ans, i, c, p)
				if err != nil {
					return nil, err
				}
				if !ok || seen[j.key] {
					continue
				}
				seen[j.key] = true
				tried, err := a.store.Tried(j.parts[0].ID, triedJoin)
				if err != nil {
					return nil, err
				}
				if !slices.Contains(tried, j.key) && !slices.Contains(tried, j.failed) {
					out = append(out, j)
				}
			}
		}
	}
	return out, nil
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
// of far more.
func (a *Archive) overlayOf(ctx context.Context, ans analyzers, i int, d Digests, name string) (Overlay, error) {
	key := ans.keys[i] + " " + d.ID.String() + " " + name
	if o, ok := a.overlays.Get(key); ok {
		return o.(Overlay), nil
	}
	o, err := ans.list[i].(Overlayer).Overlay(&joinedReader{ctx, a, []Digests{d}}, d.Size, name)
	if err == nil {
		a.overlays.Put(key, o, int64(len(key)+len(o.Name))+128)
	}
	return o, err
}

// overlaySet is the set container c holds whose first part is at path first, by the
// Overlayer i of ans: not ok if they do not make up a file.
func (a *Archive) overlaySet(ctx context.Context, ans analyzers, i int, c Hash, first string) (j joinSet, ok bool, err error) {
	stem, _, _ := overlayPart(first)
	no := func(format string, args ...any) (joinSet, bool, error) {
		a.logf("%s %s: not joined: "+format, append([]any{c, stem}, args...)...)
		return joinSet{}, false, nil
	}
	rs, err := a.store.Recipes(c)
	if err != nil {
		return j, false, err
	}
	numbered := map[int]Hash{}
	for _, m := range ListMembers(rs).Members {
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
		return j, false, nil
	}
	if len(numbered) > maxParts/2 { // a gap may follow each
		return no("%d parts", len(numbered))
	}
	var whole Overlay
	var parts []Digests
	end := int64(0)
	for n := range len(numbered) {
		m, ok := numbered[n]
		if !ok {
			return no("no part is numbered %d, of %d", n, len(numbered))
		}
		h, err := a.decodedFile(m)
		if err != nil {
			return j, false, err
		}
		by, span, err := a.spanOf(ans, h)
		if err != nil {
			return j, false, err
		}
		if by != i {
			return no("part %d is not decomposed as the first is", n)
		}
		size, err := a.Size(h)
		if err != nil {
			return j, false, err
		}
		o, err := a.overlayOf(ctx, ans, i, Digests{h, size}, stem+"."+strconv.Itoa(n))
		if ctx.Err() != nil {
			return j, false, ctx.Err()
		}
		if err != nil {
			return no("part %d: %v", n, err)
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
	// It may fail for want of an analyzer: tried again once any changes.
	set, all := sha256.New(), sha256.New()
	for _, d := range parts {
		set.Write(d.ID[:])
		set.Write(binary.LittleEndian.AppendUint64(nil, uint64(d.Size)))
	}
	for k := range ans.list {
		io.WriteString(all, ans.key(k, "")+"\n")
	}
	key := overlaidBy + " " + hex.EncodeToString(set.Sum(nil)[:16])
	return joinSet{path: whole.Name, parts: parts, by: ans.list[i], i: i, overlaid: true,
		key: key, failed: key + " " + hex.EncodeToString(all.Sum(nil)[:16])}, true, nil
}

// errNotOverlaid is of spans that no analyzer decomposes laid out as one file.
var errNotOverlaid = errors.New("no analyzer decomposes the file its spans make up")
