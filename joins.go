package reassemble

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Joinable is an Analyzer of a format that says how long a file of it is, so that one cut
// into parts, each a file of its own, can be known from the parts: rescan joins parts only
// if one says of them, joined, that they are whole, and then decomposes them.
type Joinable interface {
	// Whole reports whether r, which the analyzer sniffs as its format, says of itself that it
	// is a file of size bytes: none missing, and none over but for what slack the format's
	// writers leave. A guess is false. It reads little of r.
	Whole(r io.ReaderAt, size int64) bool
}

// Meta.Analyzer of the recipes of a joined file, a splice of its parts, and of each part, a
// range of that.
const (
	metaJoin = "join"
	metaPart = "join-part"
)

const (
	// joinedBy is View.By of a joined file, a view of its first part.
	joinedBy = "join@1"
	// triedJoin is the hint kind sets of parts are recorded under, on their first, once
	// tried: no analyzer's.
	triedJoin = "#join"
	maxParts  = 1000
	// maxJoinTries bounds the sets looked at for one first part, of parts many releases have.
	maxJoinTries = 256
)

// partName splits the name of a numbered part, X.001, into the stem X and the number.
func partName(p string) (stem string, n int, ok bool) {
	ext := path.Ext(p)
	if len(ext) != 4 {
		return "", 0, false
	}
	for _, c := range ext[1:] {
		if c < '0' || c > '9' {
			return "", 0, false
		}
	}
	n, _ = strconv.Atoi(ext[1:])
	stem = p[:len(p)-len(ext)]
	return stem, n, path.Base(stem) != "" && !strings.HasSuffix(stem, "/")
}

// partSet is the objects found at the names of one split file's parts, over every container:
// parts may be in different ones, at one path in each.
type partSet struct {
	numbered map[int][]Hash
	first    map[string][]Hash // by path: what may come before the part numbered 1
}

// partSets finds them from the paths recorded. A file's first part is X.000 or X.001, or, the
// rest being numbered from 1, X itself or X with an extension, as SQLite's multiplexor names
// the parts of X.db: X.db, X.001, X.002.
func (a *Archive) partSets(ctx context.Context) (map[string]*partSet, error) {
	sets := map[string]*partSet{}
	add := func(hs []Hash, h Hash) []Hash {
		if slices.Contains(hs, h) {
			return hs
		}
		return append(hs, h)
	}
	rows := func(fn func(p string, h Hash)) error {
		return a.store.PathRows(func(key string, h Hash) error {
			if hint := pathHint(key); hint.Kind == "" {
				fn(hint.Path, h)
			}
			return ctx.Err()
		})
	}
	if err := rows(func(p string, h Hash) {
		stem, n, ok := partName(p)
		if !ok {
			return
		}
		s := sets[stem]
		if s == nil {
			s = &partSet{map[int][]Hash{}, map[string][]Hash{}}
			sets[stem] = s
		}
		s.numbered[n] = add(s.numbered[n], h)
	}); err != nil {
		return nil, err
	}
	maps.DeleteFunc(sets, func(_ string, s *partSet) bool { return s.numbered[1] == nil })
	if len(sets) == 0 {
		return nil, nil
	}
	err := rows(func(p string, h Hash) {
		if _, _, ok := partName(p); ok {
			return
		}
		for _, stem := range []string{p, strings.TrimSuffix(p, path.Ext(p))} {
			if s := sets[stem]; s != nil {
				s.first[p] = add(s.first[p], h)
				return
			}
		}
	})
	return sets, err
}

// joinSet is parts that make a file, in order, and the analyzer that says so.
type joinSet struct {
	path  string // the file's
	parts []Digests
	by    Analyzer
	key   string // its triedJoin key
}

// joinSets finds the sets of parts not yet tried that are surely one file each: numbered
// without a gap, all as large as the first but the last, which is no larger, and whole by
// what the file says of itself (Joinable). Parts of which that is true of more than one set
// with the same first are left: nothing says which is the file.
func (a *Archive) joinSets(ctx context.Context, ans analyzers) ([]joinSet, error) {
	var by []int
	for i, an := range ans.list {
		if _, ok := an.(Joinable); ok {
			by = append(by, i)
		}
	}
	if _, ok := a.reg.Op(spliceOp); !ok || len(by) == 0 {
		return nil, nil
	}
	sets, err := a.partSets(ctx)
	if err != nil {
		return nil, err
	}
	var out []joinSet
	for _, stem := range slices.Sorted(maps.Keys(sets)) {
		s := sets[stem]
		type start struct {
			path string
			h    Hash
			next int
		}
		var starts []start
		for _, n := range []int{0, 1} {
			for _, h := range s.numbered[n] {
				starts = append(starts, start{stem, h, n + 1})
			}
		}
		for _, p := range slices.Sorted(maps.Keys(s.first)) {
			for _, h := range s.first[p] {
				starts = append(starts, start{p, h, 1})
			}
		}
		for _, st := range starts {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			js, err := a.setsFrom(ctx, ans, by, s, st.path, st.h, st.next)
			if err != nil {
				return nil, err
			}
			if len(js) > 1 {
				a.logf("%s %s: not joined: %d sets of parts would make a file of it", st.h, st.path, len(js))
				continue
			}
			out = append(out, js...)
		}
	}
	// One tried is dropped only now: it still makes another with its first part ambiguous.
	var ferr error
	out = slices.DeleteFunc(out, func(j joinSet) bool {
		tried, err := a.store.Tried(j.parts[0].ID, triedJoin)
		ferr = cmp.Or(ferr, err)
		return slices.Contains(tried, j.key)
	})
	return out, ferr
}

// setsFrom is every set that starts with first, of path p, and goes on with the parts numbered
// from next.
func (a *Archive) setsFrom(ctx context.Context, ans analyzers, by []int, s *partSet, p string, first Hash, next int) ([]joinSet, error) {
	size, err := a.Size(first)
	if errors.Is(err, ErrNotFound) || err == nil && size == 0 {
		return nil, nil // a path outlives its object
	} else if err != nil {
		return nil, err
	}
	head := make([]byte, min(size, headSize))
	if n, err := (&joinedReader{ctx, a, []Digests{{first, size}}}).ReadAt(head, 0); n < len(head) {
		if ctx.Err() != nil {
			return nil, err
		}
		a.logf("%s %s: not joined: %v", first, p, err)
		return nil, nil
	}
	by = slices.DeleteFunc(slices.Clone(by), func(i int) bool { return !ans.list[i].Sniff(head, size, Hint{Path: p}) })
	if len(by) == 0 {
		return nil, nil
	}
	one := &joinedReader{ctx, a, []Digests{{first, size}}}
	if slices.ContainsFunc(by, func(i int) bool { return ans.list[i].(Joinable).Whole(one, size) }) {
		return nil, ctx.Err() // it needs no more: what is numbered beside it is something else
	}
	// Every set of parts numbered on from it, a set ending where a part is smaller.
	whole := [][]Digests{}
	open := [][]Digests{{{first, size}}}
	tries := 0
	for n := next; len(open) > 0 && s.numbered[n] != nil && n < maxParts; n++ {
		var more [][]Digests
		for _, h := range s.numbered[n] {
			hs, err := a.Size(h)
			if errors.Is(err, ErrNotFound) || err == nil && (hs == 0 || hs > size) {
				continue
			} else if err != nil {
				return nil, err
			}
			for _, o := range open {
				if tries++; tries > maxJoinTries {
					a.logf("%s %s: not joined: too many parts are called its", first, p)
					return nil, nil
				}
				set := append(slices.Clone(o), Digests{h, hs})
				whole = append(whole, set)
				if hs == size {
					more = append(more, set)
				}
			}
		}
		open = more
	}
	var out []joinSet
	for _, set := range whole {
		r := &joinedReader{ctx, a, set}
		for _, i := range by {
			if !ans.list[i].(Joinable).Whole(r, sizeOf(set)) {
				continue
			}
			h := sha256.New()
			for _, d := range set {
				h.Write(d.ID[:])
			}
			out = append(out, joinSet{p, set, ans.list[i], ans.keys[i] + " " + hex.EncodeToString(h.Sum(nil)[:16])})
			break
		}
	}
	return out, ctx.Err()
}

func sizeOf(ds []Digests) (n int64) {
	for _, d := range ds {
		n += d.Size
	}
	return n
}

// joinedReader reads objects end to end, a range build a read: for a few small reads.
type joinedReader struct {
	ctx   context.Context
	a     *Archive
	parts []Digests
}

func (r *joinedReader) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for _, d := range r.parts {
		if off >= d.Size {
			off -= d.Size
			continue
		}
		if n == len(p) {
			return n, nil
		}
		want := min(int64(len(p)-n), d.Size-off)
		rc, err := r.a.OpenRange(r.ctx, d.ID, off, want)
		if err != nil {
			return n, err
		}
		m, err := io.ReadFull(rc, p[n:n+int(want)])
		rc.Close()
		if n += m; err != nil {
			return n, err
		}
		off = 0
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// joinParts joins the files stored cut into parts (joinSets), reporting how many. A joined file is
// kept only if the analyzer that said it is whole decomposes it: stored as a splice of its
// parts, it is a view of the first. The parts are then ranges of it, and their bytes go, if
// they build without them.
func (a *Archive) joinParts(ctx context.Context, ans analyzers, rep *RescanReport) error {
	sets, err := a.joinSets(ctx, ans)
	if err != nil {
		return err
	}
	for _, j := range sets {
		ok, err := a.join(ctx, ans, j, rep)
		var u *UnbuildableError
		if errors.As(err, &u) || errors.Is(err, ErrNotFound) { // a part lost: no reason to leave the rest
			a.logf("%s %s: not joined: %v", j.parts[0].ID, j.path, err)
			continue
		} else if err != nil {
			return err
		}
		if ok {
			rep.Joined++
		}
		if err := a.store.AddTried(j.parts[0].ID, triedJoin, []string{j.key}); err != nil {
			return err
		}
	}
	return nil
}

func (a *Archive) join(ctx context.Context, ans analyzers, j joinSet, rep *RescanReport) (bool, error) {
	size := sizeOf(j.parts)
	tctx, t := a.withTask(ctx, "join", j.path, size)
	defer t.End()
	// Each part is built whole and checked, so what is hashed is the parts end to end, and each
	// is that range of it.
	dg := a.newDigester(size)
	head := &headWriter{}
	for _, p := range j.parts {
		if err := a.Build(tctx, p.ID, io.MultiWriter(dg, head)); err != nil {
			dg.Sum()
			return false, err
		}
	}
	d := dg.Sum()
	had, err := a.Exists(d.ID)
	if err != nil {
		return false, err
	}
	segs := make([][3]int64, len(j.parts))
	ins := make([]InputSpec, len(j.parts))
	for i, p := range j.parts {
		segs[i], ins[i] = [3]int64{int64(i), 0, p.Size}, RefTo(p.ID, p.Size)
	}
	rec, err := a.joinRecipe(d, segs, ins, metaJoin)
	if err != nil {
		return false, err
	}
	var id Hash
	if err := a.batch(func(a *Archive) (err error) {
		if id, err = a.putRecipe(rec); err != nil {
			return err
		}
		return a.store.AddHead(a.id.Sum(head.b), d.Size, d.ID)
	}); err != nil {
		return false, err
	}

	hints := newHintSet()
	hints.add(d.ID, Hint{Path: j.path})
	prov, tgt := map[Hash]map[string]int{}, map[Hash]Target{}
	rs, err := a.store.Recipes(d.ID)
	if err != nil {
		return false, err
	}
	for _, r := range rs {
		noteRecipe(r.Target, r.Meta, prov, tgt)
	}
	jobs, _, err := a.builtJobs(ans, prov, tgt, hints, a.store.Tried, nil)
	if err != nil {
		return false, err
	}
	if err := a.rescanBuilt(ctx, jobs, prov, tgt, hints, rep, false); err != nil {
		return false, err
	}
	if rs, err = a.store.Recipes(d.ID); err != nil {
		return false, err
	}
	opened := slices.ContainsFunc(rs, func(r *Recipe) bool {
		if r.Meta == nil {
			return false
		}
		by, err := ParseOpID(r.Meta.Analyzer)
		return err == nil && by.Name == j.by.ID().Name
	})
	if !opened {
		a.logf("%s %s: %d parts not joined: %s does not decompose them", d.ID, j.path, len(j.parts), j.by.ID())
		if had {
			return false, nil
		}
		return false, a.batch(func(a *Archive) error { return a.store.TrashRecipe(d.ID, id, ReasonRedone) })
	}
	a.logf("%s %s: joined from %d parts", d.ID, j.path, len(j.parts))
	return true, a.batch(func(a *Archive) error {
		if err := a.store.AddView(View{Of: j.parts[0].ID, ID: d.ID, Name: path.Base(j.path), By: joinedBy}); err != nil {
			return err
		}
		if a.keepBlobs {
			return nil
		}
		freed, err := a.freeParts(ctx, j.parts, j.path, d, id)
		rep.Trashed += freed
		return err
	})
}

// freeParts gives each of parts, which end to end are d, a recipe as a range of it, and deletes
// its blob, or the recipe pack gave it for one: only if d builds without any of them, and
// without recipe id, which joins them. One decomposed itself is left. It returns the bytes of
// the blobs deleted.
func (a *Archive) freeParts(ctx context.Context, parts []Digests, path string, d Digests, id Hash) (int64, error) {
	type part struct {
		Digests
		at     int64
		blob   bool
		packed []Hash // recipes
	}
	gone, dropped := map[Hash]bool{}, setOf(id)
	seen := map[Hash]bool{}
	var todo []part
	off := int64(0)
	for _, p := range parts {
		x := part{Digests: p, at: off}
		off += p.Size
		if seen[p.ID] || p.Size == 0 {
			continue
		}
		seen[p.ID] = true
		if _, err := a.store.BlobSize(p.ID); err == nil {
			x.blob = true
		} else if !errors.Is(err, ErrNotFound) {
			return 0, err
		}
		if prov, err := a.provisionalOf(p.ID); err != nil {
			return 0, err
		} else if prov != nil {
			continue // its bytes are for its proof
		}
		rs, err := a.store.Recipes(p.ID)
		if err != nil {
			return 0, err
		}
		for _, r := range rs {
			if r.Meta != nil && (r.Meta.Analyzer == metaDelta || r.Meta.Analyzer == metaChunks) {
				rid, err := r.ID()
				if err != nil {
					return 0, err
				}
				x.packed = append(x.packed, rid)
			}
		}
		if !x.blob && (len(x.packed) == 0 || len(x.packed) < len(rs)) {
			continue // built already
		}
		for _, rid := range x.packed {
			dropped[rid] = true
		}
		gone[p.ID] = true
		todo = append(todo, x)
	}
	builds := func() (bool, error) {
		return (&buildCheck{ctx: ctx, gone: gone, dropped: dropped}).builds(a, d.ID)
	}
	if ok, err := builds(); err != nil || !ok {
		return 0, err
	}
	for _, p := range todo {
		rec, err := a.joinRecipe(p.Digests, [][3]int64{{0, p.at, p.Size}}, []InputSpec{RefTo(d.ID, d.Size)}, metaPart)
		if err != nil {
			return 0, err
		}
		if _, err := a.putRecipe(rec); err != nil {
			return 0, err
		}
	}
	var freed int64
	each := maxMembers // each group checks all that d builds from
	if a.keepsCopies() {
		each = 64 // files open at once
	}
	for group := range slices.Chunk(todo, each) {
		kept := make([]Blob, len(group)) // for retain
		for i, p := range group {
			if p.blob {
				kept[i] = a.openToRetain(p.ID, path)
			}
		}
		ok, err := func() (bool, error) { // as free does, one check for them all
			defer a.lockFrees()()
			if err := a.store.DropPins(a.now()); err != nil {
				return false, err
			}
			if ok, err := builds(); err != nil || !ok {
				return false, err
			}
			for _, p := range group {
				for _, rid := range p.packed {
					if err := a.trashRecipe(p.ID, rid, ReasonDecomposed); err != nil {
						return false, err
					}
				}
				if p.blob {
					if err := a.store.TrashBlob(p.ID, ReasonDecomposed); err != nil {
						return false, err
					}
				}
			}
			return true, nil
		}()
		for i, p := range group {
			if err == nil && ok && p.blob {
				freed += p.Size
				a.observe(Freed{ID: p.ID, Size: p.Size})
			}
			if b := kept[i]; b != nil {
				if err == nil && ok {
					err = a.retain(ctx, p.ID, p.Size, path, b)
				}
				b.Close()
			}
		}
		if err != nil || !ok {
			return freed, err
		}
	}
	return freed, nil
}

func (a *Archive) joinRecipe(d Digests, segs [][3]int64, ins []InputSpec, by string) (*Recipe, error) {
	params, err := canonicalJSON(map[string]any{"segments": segs})
	if err != nil {
		return nil, err
	}
	return &Recipe{Schema: SchemaVersion, Target: TargetOf(d), Op: spliceOp.String(), Params: params, Inputs: ins, Meta: &Meta{Analyzer: by, Tool: a.tool}}, nil
}

// headWriter keeps the first headSize bytes written.
type headWriter struct{ b []byte }

func (w *headWriter) Write(p []byte) (int, error) {
	w.b = append(w.b, p[:min(len(p), headSize-len(w.b))]...)
	return len(p), nil
}
