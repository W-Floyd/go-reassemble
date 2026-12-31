package reassemble

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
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

// Splittable is an Analyzer of a format whose files may be made in parts, and say so: a zip's
// disks. Only such parts are joined by Join, and by a rescan if named as a split zip's are.
type Splittable interface {
	Analyzer
	// LastOf returns how many parts r, of size bytes, says it is the last of: 0 if it does not
	// say so, or is all there is. It reads little.
	LastOf(r io.ReaderAt, size int64) int
	// CheckParts fails unless r, parts of sizes end to end, says of itself that it is a file
	// made in those parts, none missing, more or cut. It reads little of r, so a part another
	// has taken the place of may pass: proof, given all of r, fails unless what r says of its
	// contents is so of every byte. It may leave the end unread.
	CheckParts(r io.ReaderAt, sizes []int64) (proof func(r io.Reader) error, err error)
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
	// maxParts bounds a file's parts: a joined file's recipe lists them all.
	maxParts = 4096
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

// splitPart splits the name of a split zip's part but the last, X.z01, into the stem X and the
// number: of two digits, or as many as it needs.
func splitPart(p string) (stem string, n int, ok bool) {
	ext := path.Ext(p)
	if len(ext) < 4 || len(ext) > 6 || ext[1] != 'z' && ext[1] != 'Z' || len(ext) > 4 && ext[2] == '0' {
		return "", 0, false
	}
	for _, c := range ext[2:] {
		if c < '0' || c > '9' {
			return "", 0, false
		}
	}
	n, _ = strconv.Atoi(ext[2:])
	stem = p[:len(p)-len(ext)]
	return stem, n, n > 0 && stem != "" && !strings.HasSuffix(stem, "/")
}

// splitLast is the stem of the name of a split zip's last part, X.zip.
func splitLast(p string) (stem string, ok bool) {
	ext := path.Ext(p)
	return p[:len(p)-len(ext)], strings.EqualFold(ext, ".zip")
}

// partSet is the objects found at the names of one split file's parts, over every container:
// parts may be in different ones, at one path in each.
type partSet struct {
	numbered map[int][]Hash
	first    map[string][]Hash // by path: what may come before the part numbered 1
}

// splitSet is the objects found at the names of a split zip's parts.
type splitSet struct {
	numbered map[int][]Hash
	last     map[string][]Hash // by path
}

// partSets finds them from the paths recorded. A file's first part is X.000 or X.001, or, the
// rest being numbered from 1, X itself or X with an extension, as SQLite's multiplexor names
// the parts of X.db: X.db, X.001, X.002.
//
// firsts is the objects at each path numbered 0, as an Overlayer's parts are.
func (a *Archive) partSets(ctx context.Context) (sets map[string]*partSet, splits map[string]*splitSet, firsts map[string][]Hash, err error) {
	sets, splits, firsts = map[string]*partSet{}, map[string]*splitSet{}, map[string][]Hash{}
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
		if strings.HasSuffix(p, ".0") {
			firsts[p] = add(firsts[p], h)
			return
		}
		if stem, n, ok := splitPart(p); ok {
			s := splits[stem]
			if s == nil {
				s = &splitSet{map[int][]Hash{}, map[string][]Hash{}}
				splits[stem] = s
			}
			s.numbered[n] = add(s.numbered[n], h)
			return
		}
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
		return nil, nil, nil, err
	}
	maps.DeleteFunc(sets, func(_ string, s *partSet) bool { return s.numbered[1] == nil })
	maps.DeleteFunc(splits, func(_ string, s *splitSet) bool { return s.numbered[1] == nil })
	if len(sets)+len(splits) == 0 {
		return nil, nil, firsts, nil
	}
	err = rows(func(p string, h Hash) {
		if _, _, ok := partName(p); ok {
			return
		}
		if stem, ok := splitLast(p); ok && splits[stem] != nil {
			s := splits[stem]
			s.last[p] = add(s.last[p], h)
		}
		for _, stem := range []string{p, strings.TrimSuffix(p, path.Ext(p))} {
			if s := sets[stem]; s != nil {
				s.first[p] = add(s.first[p], h)
				return
			}
		}
	})
	return sets, splits, firsts, err
}

// joinSet is parts that make a file, in order, and the analyzer that says so.
type joinSet struct {
	path  string // the file's
	parts []Digests
	by    Analyzer
	i     int                   // by's index
	key   string                // its triedJoin key
	proof func(io.Reader) error // Splittable's, nil if by is only Joinable
	split bool                  // by said so as a Splittable

	// overlaid says the parts are an Overlayer's spans, and gaps (gapPart): any analyzer may
	// decompose the file, by not being its own. failed is then the key if none does.
	overlaid bool
	failed   string
}

func newJoinSet(ans analyzers, i int, path string, parts []Digests) joinSet {
	h := sha256.New()
	for _, d := range parts {
		h.Write(d.ID[:])
	}
	return joinSet{path: path, parts: parts, by: ans.list[i], i: i, key: ans.keys[i] + " " + hex.EncodeToString(h.Sum(nil)[:16])}
}

// joinSets finds the sets of parts not yet tried that are surely one file each: numbered
// without a gap, all as large as the first but the last, which is no larger, and whole by
// what the file says of itself (Joinable). Parts of which that is true of more than one set
// with the same first are left: nothing says which is the file.
func (a *Archive) joinSets(ctx context.Context, ans analyzers) ([]joinSet, error) {
	var by, splitBy []int
	overlays := false
	for i, an := range ans.list {
		if _, ok := an.(Joinable); ok {
			by = append(by, i)
		}
		if _, ok := an.(Splittable); ok {
			splitBy = append(splitBy, i)
		}
		_, ok := an.(Overlayer)
		overlays = overlays || ok
	}
	if _, ok := a.reg.Op(spliceOp); !ok || len(by)+len(splitBy) == 0 && !overlays {
		return nil, nil
	}
	sets, splits, firsts, err := a.partSets(ctx)
	if err != nil {
		return nil, err
	}
	n := len(sets) + len(splits)
	next, end := func() context.Context { return ctx }, func() {}
	defer func() { end() }()
	if n > 0 { // telling reads the parts, which may be builds
		tctx, t := a.countTask(ctx, "finding", "split files", "names", int64(n))
		end = t.End
		t.setETA(func() (time.Duration, bool) { return 0, true }) // one name may take as long as all the others
		next = countSteps(tctx, n)
	}
	var out []joinSet
	for _, stem := range slices.Sorted(maps.Keys(sets)) {
		ctx, s := next(), sets[stem]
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
	for _, stem := range slices.Sorted(maps.Keys(splits)) {
		js, err := a.splitSetsOf(next(), ans, splitBy, splits[stem])
		if err != nil {
			return nil, err
		}
		out = append(out, js...)
	}
	// One tried is dropped only now: it still makes another with its first part ambiguous.
	var ferr error
	out = slices.DeleteFunc(out, func(j joinSet) bool {
		tried, err := a.store.Tried(j.parts[0].ID, triedJoin)
		ferr = cmp.Or(ferr, err)
		return slices.Contains(tried, j.key)
	})
	if ferr != nil {
		return nil, ferr
	}
	for i, j := range out { // passed by an answer kept, which is no proof
		if !j.split || j.proof != nil {
			continue
		}
		if out[i].proof, err = j.by.(Splittable).CheckParts(&joinedReader{ctx: ctx, a: a, parts: j.parts}, partSizes(j.parts)); err != nil {
			a.logf("%s %s: not joined: %v", j.parts[0].ID, j.path, err)
		}
	}
	out = slices.DeleteFunc(out, func(j joinSet) bool { return j.split && j.proof == nil })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	next()
	end()
	if overlays {
		os, err := a.overlaySets(ctx, ans, firsts)
		if err != nil {
			return nil, err
		}
		out = append(out, os...)
	}
	return out, nil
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
	one := []Digests{{first, size}}
	var head []byte
	by = slices.DeleteFunc(slices.Clone(by), func(i int) bool {
		return askParts(ctx, a, ans.keys[i]+" sniffs "+p, one, func(r io.ReaderAt) int {
			if head == nil && err == nil {
				b := make([]byte, min(size, headSize))
				var n int
				if n, err = r.ReadAt(b, 0); n == len(b) {
					head, err = b, nil
				}
			}
			if head != nil && ans.list[i].Sniff(head, size, Hint{Path: p}) {
				return 1
			}
			return 0
		}) == 0
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		a.logf("%s %s: not joined: %v", first, p, err)
		return nil, nil
	}
	if len(by) == 0 {
		return nil, nil
	}
	whole := func(i int, set []Digests) bool {
		return askParts(ctx, a, ans.keys[i]+" whole", set, func(r io.ReaderAt) int {
			if ans.list[i].(Joinable).Whole(r, sizeOf(set)) {
				return 1
			}
			return 0
		}) > 0
	}
	if slices.ContainsFunc(by, func(i int) bool { return whole(i, one) }) {
		return nil, ctx.Err() // it needs no more: what is numbered beside it is something else
	}
	// Every set of parts numbered on from it, a set ending where a part is smaller.
	var ended [][]Digests
	open := [][]Digests{one}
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
				ended = append(ended, set)
				if hs == size {
					more = append(more, set)
				}
			}
		}
		open = more
	}
	var out []joinSet
	for _, set := range ended {
		for _, i := range by {
			if !whole(i, set) {
				continue
			}
			out = append(out, newJoinSet(ans, i, p, set))
			break
		}
	}
	return out, ctx.Err()
}

// splitSetsOf is the sets of s's parts that make a file each by what it says of its parts: the
// last says how many. Of sets that share their first part or their last none is given, as
// nothing says which is the file.
func (a *Archive) splitSetsOf(ctx context.Context, ans analyzers, by []int, s *splitSet) ([]joinSet, error) {
	var found []joinSet
	sized := map[int][]Digests{}
	numbered := func(n int) ([]Digests, error) {
		if ds, ok := sized[n]; ok {
			return ds, nil
		}
		var ds []Digests
		for _, h := range s.numbered[n] {
			if size, err := a.Size(h); err == nil {
				ds = append(ds, Digests{h, size})
			} else if !errors.Is(err, ErrNotFound) { // a path outlives its object
				return nil, err
			}
		}
		sized[n] = ds
		return ds, nil
	}
	for _, p := range slices.Sorted(maps.Keys(s.last)) {
	last:
		for _, h := range s.last[p] {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			size, err := a.Size(h)
			if errors.Is(err, ErrNotFound) {
				continue
			} else if err != nil {
				return nil, err
			}
			end := Digests{h, size}
			for _, i := range by {
				an := ans.list[i].(Splittable)
				n := askParts(ctx, a, ans.keys[i]+" last of", []Digests{end}, func(r io.ReaderAt) int { return an.LastOf(r, size) })
				if n < 2 || n > maxParts {
					continue
				}
				sets := [][]Digests{make([]Digests, 0, n)}
				for k := 1; k < n; k++ {
					ds, err := numbered(k)
					if err != nil {
						return nil, err
					}
					if len(ds) == 0 {
						continue last
					}
					if len(sets)*len(ds) > maxJoinTries {
						a.logf("%s %s: not joined: too many parts are called its", h, p)
						continue last
					}
					for _, set := range sets {
						for _, d := range ds[1:] {
							sets = append(sets, append(append(make([]Digests, 0, n), set...), d))
						}
					}
					for j := range len(sets) / len(ds) {
						sets[j] = append(sets[j], ds[0])
					}
				}
				for _, set := range sets {
					set = append(set, end)
					j := newJoinSet(ans, i, p, set)
					j.split = true
					if askParts(ctx, a, ans.keys[i]+" parts", set, func(r io.ReaderAt) int {
						if j.proof, err = an.CheckParts(r, partSizes(set)); err != nil {
							return 0
						}
						return 1
					}) > 0 {
						found = append(found, j)
					}
				}
			}
		}
	}
	firsts, lasts := map[Hash]int{}, map[Hash]int{}
	for _, j := range found {
		firsts[j.parts[0].ID]++
		lasts[j.parts[len(j.parts)-1].ID]++
	}
	return slices.DeleteFunc(found, func(j joinSet) bool {
		n := max(firsts[j.parts[0].ID], lasts[j.parts[len(j.parts)-1].ID])
		if n > 1 {
			a.logf("%s %s: not joined: %d sets of parts would make a file of it", j.parts[0].ID, j.path, n)
		}
		return n > 1
	}), ctx.Err()
}

func partSizes(ds []Digests) []int64 {
	out := make([]int64, len(ds))
	for i, d := range ds {
		out[i] = d.Size
	}
	return out
}

func sizeOf(ds []Digests) (n int64) {
	for _, d := range ds {
		n += d.Size
	}
	return n
}

// askParts is what ask says of parts end to end, kept under what and them, as overlayOf keeps its
// answers: every search asks of every set again, those tried too. An answer after a failed read
// is not kept.
func askParts(ctx context.Context, a *Archive, what string, parts []Digests, ask func(io.ReaderAt) int) int {
	set := sha256.New()
	for _, d := range parts {
		set.Write(d.ID[:])
	}
	key := "ask " + what + " " + hex.EncodeToString(set.Sum(nil))
	if v, ok := a.overlays.Get(key); ok {
		return v.(int)
	}
	r := &joinedReader{ctx: ctx, a: a, parts: parts}
	v := ask(r)
	if !r.failed.Load() {
		a.overlays.Put(key, v, int64(len(key))+128)
	}
	return v
}

// joinedReader reads objects end to end, a range build a read: for a few small reads.
type joinedReader struct {
	ctx    context.Context
	a      *Archive
	parts  []Digests
	name   string      // the one part's, if known
	failed atomic.Bool // a read short of the end did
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
		m, err := r.readPart(p[n:n+int(want)], d.ID, off)
		if n += m; err != nil {
			r.failed.Store(true)
			return n, err
		}
		off = 0
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// calledAt is a name for h to be shown by: where it is found (FoundAt), or its hash.
func (a *Archive) calledAt(h Hash) string {
	key := "called " + h.String()
	if v, ok := a.overlays.Get(key); ok {
		return v.(string)
	}
	name, ref, err := a.FoundAt(h)
	if err != nil {
		return h.String()
	}
	name = cmp.Or(name, ref, h.String())
	a.overlays.Put(key, name, int64(len(key)+len(name))+128)
	return name
}

// readPart is a task, for what is built to read it to be under.
func (r *joinedReader) readPart(p []byte, h Hash, off int64) (int, error) {
	name := r.name
	if name == "" {
		name = r.a.calledAt(h)
	}
	ctx, t := StartTask(r.ctx, "read", name, int64(len(p)))
	defer t.End()
	rc, err := r.a.OpenRange(ctx, h, off, int64(len(p)))
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	n, err := io.ReadFull(rc, p)
	t.Add(int64(n))
	return n, err
}

// JoinParts joins the files stored cut into parts, as Rescan does last, and does nothing else of
// it: for once files were ingested, as Ingest joins only spans (joinSpans), other parts coming in
// any order. Of the report only Joined, Trashed and Unbuildable are set. With nothing to join it
// costs a read of the paths recorded, and a few small ones of what is named as a part.
func (a *Archive) JoinParts(ctx context.Context) (RescanReport, error) {
	defer a.writing()()
	var rep RescanReport
	_, err := a.joinParts(ctx, a.analyzers(), &rep)
	return rep, err
}

// joinParts joins the files stored cut into parts (joinSets), reporting how many. A joined file is
// kept only if the analyzer that said it is whole decomposes it: stored as a splice of its
// parts, it is a view of the first. The parts are then ranges of it, and their bytes go, if
// they build without them. lost has the key of each set not joined as a part does not build.
func (a *Archive) joinParts(ctx context.Context, ans analyzers, rep *RescanReport) (lost map[string]bool, err error) {
	sets, err := a.joinSets(ctx, ans)
	if err != nil {
		return nil, err
	}
	lost = map[string]bool{}
	for _, j := range sets {
		key := j.key
		_, err := a.join(ctx, ans, j, rep, nil, nil)
		var u *UnbuildableError
		var no *UnjoinableError
		if errors.As(err, &no) {
			a.logf("%s %s: %v", j.parts[0].ID, j.path, no)
			key = cmp.Or(j.failed, key)
		} else if errors.As(err, &u) || errors.Is(err, ErrNotFound) { // a part lost: no reason to leave the rest
			a.logf("%s %s: not joined: %v", j.parts[0].ID, j.path, err)
			lost[key] = true
			continue
		} else if err != nil {
			return lost, err
		} else {
			rep.Joined++
		}
		if err := a.store.AddTried(j.parts[0].ID, triedJoin, []string{key}); err != nil {
			return lost, err
		}
	}
	return lost, a.freeJoined(ctx, rep)
}

// freeJoined lets go of the parts still stored of files joined before, trying each file once in an archive's life.
func (a *Archive) freeJoined(ctx context.Context, rep *RescanReport) error {
	if a.keepBlobs {
		return nil
	}
	var vs []View
	if err := a.store.ViewRows(func(v View) error {
		if v.By == joinedBy {
			vs = append(vs, v)
		}
		return nil
	}); err != nil {
		return err
	}
	for _, v := range vs {
		if _, asked := a.partsAsked.Load(v.ID); asked {
			continue
		}
		rs, err := a.store.Recipes(v.ID)
		if err != nil {
			return err
		}
		if ListedRecipe(rs) == nil {
			continue
		}
		for _, r := range rs {
			parts := laidOut(r)
			if len(parts) == 0 || parts[0].ID != v.Of {
				continue
			}
			stored := false
			for _, p := range parts {
				if isGap(p) {
					continue
				}
				if _, err := a.store.BlobSize(p.ID); err == nil {
					stored = true
					break
				} else if !errors.Is(err, ErrNotFound) {
					return err
				}
			}
			if !stored {
				continue
			}
			id, err := r.ID()
			if err != nil {
				return err
			}
			a.partsAsked.Store(v.ID, true)
			freed, err := a.freeParts(ctx, parts, v.Name, r.Target.Digests(), id, nil)
			rep.Trashed += freed
			var u *UnbuildableError
			if errors.As(err, &u) || errors.Is(err, ErrNotFound) {
				a.logf("%s %s: its parts are kept: %v", v.ID, v.Name, err)
			} else if err != nil {
				a.partsAsked.Delete(v.ID)
				return err
			}
		}
	}
	return nil
}

// UnjoinableError is Join's of parts that are not one file by its format: they are as they
// were.
type UnjoinableError struct{ Err error }

func (e *UnjoinableError) Error() string { return "not joined: " + e.Err.Error() }
func (e *UnjoinableError) Unwrap() error { return e.Err }

// ErrNoSplittable is Join's when the archive runs no analyzer that could join any parts, for its
// effort or its registry: it says nothing of the parts.
var ErrNoSplittable = errors.New("no analyzer of a format that is split into parts runs")

// Joined is the file Join made: MembersIn lists what it holds.
type Joined struct {
	Digests
	Analyzer string // that decomposed it
	// Bytes of blobs, its parts', let go of by this call as it now builds them: moved to
	// trash, and destroyed (JoinOptions.Destroy).
	Trashed, Destroyed int64
}

// JoinOptions chooses what Join does with the parts' blobs.
type JoinOptions struct {
	// Destroy are the parts whose blobs are destroyed, not moved to trash: those the caller
	// brought for this, and can get again. Name only one whose bytes its own ingest was the
	// first to store: it reported Stored with no Recipe, and not Existing. Of any other, or
	// one not known, leave it out, and it goes to trash.
	//
	// They go on Purge's proof: each part is rebuilt whole, its hash checked, from what is on
	// disk, no part's blob, nor any provisional recipe, being read. That is the time of
	// building the joined file once more, and scratch space for up to its size.
	// If one does not build, Join fails, and lets go of no part.
	Destroy []Hash
}

// partsProof is what freeParts needs to destroy blobs, and says it did.
type partsProof struct {
	own       map[Hash]bool
	destroyed int64
}

// Join makes a file of parts, stored objects, in the order given: nothing goes by their names.
// Its format must be one that says how it was cut (Splittable), and all of its content is
// checked against what it says, or Join fails with an UnjoinableError. hint is the file's.
//
// It needs a Splittable analyzer to run: of the built-in ones zip does, at EffortFull and
// EffortExpose. At EffortStore none does, and Join fails with ErrNoSplittable, but for parts
// joined before.
//
// The file is then an object, decomposed, a view of its first part (View.By join@1), and each
// part is a range of it: the parts' blobs go, unless the archive keeps blobs. It keeps the
// parts, as its recipe lists them, so a ref to it does. Until that is set, the parts need refs
// of their own, as anything ingested does.
//
// Those blobs go to trash, for the store's retention, but for the ones opts says to destroy. The
// joined file's own, if it was stored before, always goes to trash. A store that cannot destroy
// has them all in trash: Joined says which it was.
//
// The scratch space of processes killed since the store was opened is freed first.
//
// It may be repeated, and returns the same. Stopped, even killed, it loses nothing: run again,
// it starts over, but finds the objects it stored, and lets go of the parts it had not yet.
func (a *Archive) Join(ctx context.Context, parts []Hash, hint Hint, opts JoinOptions) (Joined, error) {
	defer a.writing()()
	if o, ok := a.root.(OrphanRemover); ok { // a caller may have reserved space for this Join alone
		if err := o.RemoveOrphans(); err != nil {
			a.logf("join: scratch space of dead processes: %v", err)
		}
	}
	no := func(format string, args ...any) (Joined, error) {
		return Joined{}, &UnjoinableError{fmt.Errorf(format, args...)}
	}
	if len(parts) < 2 || len(parts) > maxParts {
		return no("%d parts: want 2 to %d", len(parts), maxParts)
	}
	if _, ok := a.reg.Op(spliceOp); !ok {
		return Joined{}, fmt.Errorf("reassemble: join: %s is not registered", spliceOp)
	}
	ds := make([]Digests, len(parts))
	for i, h := range parts {
		size, err := a.Size(h)
		if err != nil {
			return Joined{}, fmt.Errorf("part %d: %w", i+1, err)
		}
		if size == 0 {
			return no("part %d is empty", i+1)
		}
		ds[i] = Digests{h, size}
	}
	var pp *partsProof
	for _, h := range opts.Destroy {
		if !slices.Contains(parts, h) {
			return Joined{}, fmt.Errorf("reassemble: join: %s, to be destroyed, is not a part", h)
		}
	}
	if _, ok := a.store.(destroyer); ok && len(opts.Destroy) > 0 {
		pp = &partsProof{own: setOf(opts.Destroy...)}
	}
	var rep RescanReport
	joined := func(d Digests, by string) Joined {
		j := Joined{Digests: d, Analyzer: by, Trashed: rep.Trashed}
		if pp != nil {
			j.Destroyed = pp.destroyed
		}
		return j
	}
	d, id, by, err := a.joinedOf(ctx, ds)
	if err != nil {
		return Joined{}, err
	}
	if by != "" { // but killed before it let go of the parts, perhaps
		err := a.thenLetGo(ctx, func(a *Archive) error { return a.recordPath(hint, d.ID) }, ds, d, id, hint.Path, &rep, pp)
		return joined(d, by), err
	}
	ans := a.analyzers()
	if !slices.ContainsFunc(ans.list, func(an Analyzer) bool { _, ok := an.(Splittable); return ok }) {
		return Joined{}, fmt.Errorf("reassemble: join: %w at effort %s", ErrNoSplittable, a.effort)
	}
	r := &joinedReader{ctx: ctx, a: a, parts: ds}
	size := sizeOf(ds)
	head := make([]byte, min(size, headSize))
	if _, err := r.ReadAt(head, 0); err != nil {
		return Joined{}, err
	}
	why := errors.New("no format that is split into parts")
	for i, an := range ans.list {
		sp, ok := an.(Splittable)
		if !ok || !an.Sniff(head, size, hint) {
			continue
		}
		proof, err := sp.CheckParts(r, partSizes(ds))
		if ctx.Err() != nil {
			return Joined{}, ctx.Err()
		}
		if err != nil {
			why = fmt.Errorf("%s: %w", an.ID(), err)
			continue
		}
		j := newJoinSet(ans, i, hint.Path, ds)
		j.proof = proof
		if d, err = a.join(ctx, ans, j, &rep, pp, nil); err != nil {
			return Joined{}, err
		}
		if err := a.recordPath(hint, d.ID); err != nil {
			return Joined{}, err
		}
		return joined(d, an.ID().String()), nil
	}
	return Joined{}, &UnjoinableError{why}
}

// joinedOf is the file parts were joined to, the recipe that does, and by what it is
// decomposed: "" if they were not, or not to the end, or it no longer builds.
func (a *Archive) joinedOf(ctx context.Context, parts []Digests) (d Digests, id Hash, by string, err error) {
	vs, err := a.store.Views(parts[0].ID)
	if err != nil {
		return d, id, "", err
	}
	for _, v := range vs {
		if v.By != joinedBy {
			continue
		}
		rs, err := a.store.Recipes(v.ID)
		if err != nil {
			return d, id, "", err
		}
		l := ListedRecipe(rs)
		i := slices.IndexFunc(rs, func(r *Recipe) bool { return slices.Equal(joinedParts(r), parts) })
		if l == nil || i < 0 {
			continue
		}
		if ok, err := a.buildsNow(ctx, v.ID); err != nil {
			return d, id, "", err
		} else if !ok {
			continue
		}
		id, err = rs[i].ID()
		return l.Target.Digests(), id, l.Meta.Analyzer, err
	}
	return d, id, "", nil
}

// joinedParts are the parts r joins, nil if it is no recipe of a joined file's.
func joinedParts(r *Recipe) []Digests {
	parts := laidOut(r)
	if slices.ContainsFunc(parts, isGap) { // members' zeros: not parts
		return nil
	}
	return parts
}

// laidOut is joinedParts, with the gaps between them.
func laidOut(r *Recipe) []Digests {
	if r.Meta == nil || r.Meta.Analyzer != metaJoin {
		return nil
	}
	var p struct {
		Segments [][3]int64 `json:"segments"`
	}
	if err := json.Unmarshal(r.Params, &p); err != nil {
		return nil
	}
	out := make([]Digests, len(p.Segments))
	for i, s := range p.Segments {
		if s[0] < 0 {
			out[i] = gapPart(s[2])
			continue
		}
		if s[0] >= int64(len(r.Inputs)) {
			return nil
		}
		in := r.Inputs[s[0]].Ref
		if in == nil || s[1] != 0 || s[2] != in.Size {
			return nil
		}
		out[i] = Digests{in.ID, in.Size}
	}
	return out
}

// join makes the file of j's parts, or fails with an UnjoinableError. open has the analyzers
// decompose it, if not decomposeParts.
func (a *Archive) join(ctx context.Context, ans analyzers, j joinSet, rep *RescanReport, pp *partsProof, open func(d Digests) error) (Digests, error) {
	if open == nil {
		open = func(d Digests) error { return a.decomposeParts(ctx, ans, j, d, rep) }
	}
	size := sizeOf(j.parts)
	tctx, t := a.withTask(ctx, "join", j.path, size)
	defer t.End()
	d, head, err := a.readParts(tctx, j)
	if err != nil {
		return d, err
	}
	had, err := a.Exists(d.ID)
	if err != nil {
		return d, err
	}
	segs := make([][3]int64, len(j.parts))
	ins := make([]InputSpec, 0, len(j.parts))
	for i, p := range j.parts {
		if isGap(p) {
			segs[i] = [3]int64{-1, 0, p.Size}
			continue
		}
		segs[i] = [3]int64{int64(len(ins)), 0, p.Size}
		ins = append(ins, RefTo(p.ID, p.Size))
	}
	rec, err := a.joinRecipe(d, segs, ins, metaJoin)
	if err != nil {
		return d, err
	}
	var id Hash
	if err := a.batch(func(a *Archive) (err error) {
		if id, err = a.putRecipe(rec); err != nil {
			return err
		}
		return a.store.AddHead(a.id.Sum(head), d.Size, d.ID)
	}); err != nil {
		return d, err
	}
	opened := func() (bool, error) {
		rs, err := a.store.Recipes(d.ID)
		return slices.ContainsFunc(rs, func(r *Recipe) bool {
			if r.Meta == nil {
				return false
			}
			by, err := ParseOpID(r.Meta.Analyzer)
			return err == nil && (j.overlaid || by.Name == j.by.ID().Name)
		}), err
	}
	ok, err := opened()
	t.End() // what follows shows for itself
	if err == nil && !ok {
		if err = open(d); err == nil {
			ok, err = opened()
		}
	}
	if err != nil {
		return d, err
	}
	if !ok {
		if !had {
			if err := a.batch(func(a *Archive) error { return a.store.TrashRecipe(d.ID, id, ReasonRedone) }); err != nil {
				return d, err
			}
		}
		if j.overlaid {
			return d, &UnjoinableError{errNotOverlaid}
		}
		return d, &UnjoinableError{fmt.Errorf("%s does not decompose the %d parts", j.by.ID(), len(j.parts))}
	}
	a.logf("%s %s: joined from %d parts", d.ID, j.path, len(j.parts))
	return d, a.thenLetGo(ctx, func(a *Archive) error {
		return a.store.AddView(View{Of: j.parts[0].ID, ID: d.ID, Name: path.Base(j.path), By: joinedBy})
	}, j.parts, d, id, j.path, rep, pp)
}

// thenLetGo is record, committed, and letGo: what that checks takes too long to keep other
// writers waiting.
func (a *Archive) thenLetGo(ctx context.Context, record func(a *Archive) error, parts []Digests, d Digests, id Hash, path string, rep *RescanReport, pp *partsProof) error {
	if err := a.batch(record); err != nil {
		return err
	}
	return a.letGo(ctx, parts, d, id, path, rep, pp)
}

// letGo has d, which recipe id joins, build its parts, and lets go of their bytes, and its own.
func (a *Archive) letGo(ctx context.Context, parts []Digests, d Digests, id Hash, path string, rep *RescanReport, pp *partsProof) error {
	if a.keepBlobs {
		return nil
	}
	if _, err := a.store.BlobSize(d.ID); err == nil { // it was stored before
		if err := a.batch(func(a *Archive) error { return a.freeOpened(ctx, d.ID, path, nil) }); err != nil {
			return err
		}
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	freed, err := a.freeParts(ctx, parts, path, d, id, pp)
	rep.Trashed += freed
	return err
}

// readParts hashes j's parts end to end, and has j's proof read them. Each part is built whole
// and checked, so what is hashed is the parts, and each is that range of it.
func (a *Archive) readParts(ctx context.Context, j joinSet) (Digests, []byte, error) {
	dg := a.newDigester(sizeOf(j.parts))
	head := &headWriter{}
	w := io.MultiWriter(dg, head)
	proved := make(chan error, 1)
	var pw *io.PipeWriter
	if j.proof != nil {
		var pr *io.PipeReader
		pr, pw = io.Pipe()
		w = io.MultiWriter(dg, head, pw)
		go func() {
			err := j.proof(pr)
			if err != nil {
				err = &UnjoinableError{err}
				pr.CloseWithError(err)
			} else {
				io.Copy(io.Discard, pr)
			}
			proved <- err
		}()
	}
	cm := newChunkMap()
	cm.segments = true
	for _, p := range j.parts {
		cm.add(p.Size)
	}
	t := TaskOf(ctx)
	t.setChunks(cm)
	w = &taskWriter{w: w, t: t}
	var err error
	for i, p := range j.parts {
		cm.set(i, ChunkActive)
		if isGap(p) {
			err = writeZeroes(w, p.Size)
		} else {
			err = a.Build(ctx, p.ID, w)
		}
		if err != nil {
			break
		}
		cm.set(i, ChunkDone)
	}
	d := dg.Sum()
	if pw != nil {
		pw.CloseWithError(err)
		var no *UnjoinableError
		if perr := <-proved; err == nil || errors.As(err, &no) { // else the proof failed for want of the rest
			err = perr
		}
	}
	return d, head.b, err
}

// objectOf is d, j's parts end to end, read where they are.
func (a *Archive) objectOf(ctx context.Context, ans analyzers, j joinSet, d Digests) *partsObject {
	starts := make([]int64, len(j.parts))
	for i := range starts[1:] {
		starts[i+1] = starts[i] + j.parts[i].Size
	}
	obj := &partsObject{a: a, ctx: ctx, parts: j.parts, starts: starts, d: d, hint: Hint{Path: j.path}}
	if j.overlaid {
		obj.zero = map[Hash]bool{{}: true}
	} else {
		obj.again = ans.key(j.i, "")
	}
	return obj
}

// decomposeParts has the analyzers decompose d, j's parts end to end, read where they are.
func (a *Archive) decomposeParts(ctx context.Context, ans analyzers, j joinSet, d Digests, rep *RescanReport) error {
	var mu sync.Mutex
	return concurrently(ctx, a, "joining", []Hash{d.ID}, func(h Hash) Hash { return h }, map[Hash]int64{d.ID: d.Size}, func(Hash) string { return "" }, func(a *Archive, h Hash, prog *progress, pool *idlePool) error {
		claimed := claimObject(a, h)
		defer claimed.release()
		octx, t := a.withTask(objParent(ctx, prog, false, h), "object", j.path, d.Size)
		defer t.End()
		prog.track(h, t)
		obj := a.objectOf(octx, ans, j, d)
		defer obj.close()
		s := a.newSession(ans)
		s.idle, s.barred = pool, setOf(h)
		s.retries, s.joined = true, rep.joining(&mu)
		defer a.letSpansGo(s, nil)
		ok, err := a.decompose(octx, obj, 0, s, &ancestors{h: h, size: d.Size, parts: true})
		if err == nil {
			err = a.openSpans(octx, s)
		}
		if err == nil && !ok && obj.readFailures() > 0 {
			return fmt.Errorf("%s: its parts could not be read", j.path)
		}
		return err
	})
}

// freeParts gives each of parts, which end to end are d, a recipe as a range of it, and deletes
// its blob, or the recipe pack gave it for one: only if d builds without any of them, and
// without recipe id, which joins them. One decomposed itself is left. What in d builds only as a
// delta of a part is first stored whole (inTheWay). It returns the bytes of the blobs moved to
// trash.
//
// With pp, the blobs of pp.own are destroyed: but first every part is rebuilt with all their
// blobs hidden (proveWithout), and each batch that deletes some checks that what that read is
// stored still. That check of the index alone is enough only for trash. A file goes once a
// checkpoint has made durable its row's deletion, and with it the recipes and blobs before it.
func (a *Archive) freeParts(ctx context.Context, parts []Digests, path string, d Digests, id Hash, pp *partsProof) (int64, error) {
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
		if seen[p.ID] || p.Size == 0 || isGap(p) {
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
			if isPacked(r) {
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
	if len(todo) == 0 {
		return 0, nil
	}
	type undone struct{ target, recipe Hash }
	var deltas []undone // of what is stored whole instead
	var x *aheadCheck
	// Reads every recipe under d: without the write lock, unless a is in a batch already.
	builds := func(a *Archive) (ok bool, err error) {
		_, t := a.countTask(ctx, "freeing", path, "recipes", 0)
		defer t.End()
		x, ok, err = a.checkAhead(&buildCheck{ctx: ctx, gone: gone, dropped: dropped, count: func(n int) { t.Add(int64(n)) }}, d.ID)
		return ok, err
	}
	inBatch := a.work != nil || a.uncommitted() // others' writes in it are in no commit yet
	ok, err := builds(a)
	if err != nil {
		return 0, err
	}
	if !ok {
		room := int64(0)
		for _, p := range todo {
			if p.blob {
				room += p.Size
			}
		}
		whole, err := a.inTheWay(x.c, d.ID, room)
		if err != nil {
			return 0, err
		}
		if len(whole) == 0 {
			a.logf("%s %s: keeping its parts: it does not build without them", d.ID, path)
			return 0, nil
		}
		for _, w := range whole {
			a.logf("%s: stored whole, not as a delta: %s needs its parts for it", w.ID, path)
			if err := a.keepAsBlob(ctx, w.ID, TargetOf(w)); err != nil {
				return 0, err
			}
			ids, err := a.recipesWhere(w.ID, isPacked)
			if err != nil {
				return 0, err
			}
			for rid := range ids {
				dropped[rid] = true
				deltas = append(deltas, undone{w.ID, rid})
			}
		}
		if ok, err = builds(a); err != nil || !ok {
			return 0, err
		}
	}
	if err := a.batch(func(a *Archive) error {
		for _, p := range todo {
			rec, err := a.joinRecipe(p.Digests, [][3]int64{{0, p.at, p.Size}}, []InputSpec{RefTo(d.ID, d.Size)}, metaPart)
			if err != nil {
				return err
			}
			if _, err := a.putRecipe(rec); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return 0, err
	}
	if pp != nil && !slices.ContainsFunc(todo, func(p part) bool { return p.blob && pp.own[p.ID] }) {
		pp = nil
	}
	var pr *proof
	prove := func(todo []part) error {
		hs := make([]Hash, len(todo))
		size := int64(0)
		for i, p := range todo {
			hs[i] = p.ID
			size += p.Size
		}
		tctx, t := a.countTask(ctx, "join", "proving", "bytes", size)
		defer t.End()
		for range proofTries {
			var err error
			// Kept, or each part of a compressed member would inflate or deflate it from its start.
			if pr, err = a.proveWithout(tctx, hs, gone, dropped, max(d.Size, DefaultBuildCache), t); err == nil {
				return nil
			}
			if at, ok := a.committed(); ctx.Err() != nil || !ok || at == pr.at {
				return fmt.Errorf("reassemble: join: a part does not build without its blob: %w", err)
			}
			t.Add(-pr.size)
		}
		return errProofChanging
	}
	if pp != nil {
		if err := prove(todo); err != nil {
			return 0, err
		}
	}
	var freed int64
	each := maxMembers
	if a.keepsCopies() {
		each = 64 // files open at once
	}
	for tries, checks := 0, 1; len(todo) > 0; {
		group := todo[:min(each, len(todo))]
		kept := make([]Blob, len(group)) // for retain
		for i, p := range group {
			if p.blob {
				kept[i] = a.openToRetain(p.ID, path)
			}
		}
		ok, stands, held := false, true, true
		err := a.batch(func(a *Archive) error { // as free does, one check for them all
			defer a.lockFrees()()
			if err := a.store.DropPins(a.now()); err != nil {
				return err
			}
			var err error
			if !inBatch {
				if ok, err = x.holds(a); err != nil {
					return err
				}
			}
			if !ok && !inBatch && checks < checkTries {
				held = false
				return nil
			}
			if !ok {
				if ok, err = builds(a); err != nil || !ok {
					return err
				}
			}
			if pr != nil {
				if stands, err = pr.stands(a); err != nil || !stands {
					return err
				}
			}
			for _, u := range deltas {
				if err := a.trashRecipe(u.target, u.recipe, ReasonRedone); err != nil {
					return err
				}
			}
			for _, p := range group {
				for _, rid := range p.packed {
					if err := a.trashRecipe(p.ID, rid, ReasonDecomposed); err != nil {
						return err
					}
				}
				if !p.blob {
					continue
				}
				if pp != nil && pp.own[p.ID] {
					err = pr.destroyPart(a, p.ID)
				} else {
					err = a.store.TrashBlob(p.ID, ReasonDecomposed)
				}
				if err != nil {
					return err
				}
			}
			return nil
		})
		done := err == nil && ok && stands && held
		if done {
			deltas = nil
		}
		for i, p := range group {
			if done && p.blob {
				own := pp != nil && pp.own[p.ID]
				if own {
					pp.destroyed += p.Size
				} else {
					freed += p.Size
				}
				a.observe(Freed{ID: p.ID, Size: p.Size, Destroyed: own})
			}
			if b := kept[i]; b != nil {
				if err == nil && done {
					err = a.retain(ctx, p.ID, p.Size, path, b)
				}
				b.Close()
			}
		}
		if err == nil && !held {
			checks++
			if ok, err = builds(a); err == nil && ok {
				continue
			}
		}
		if err != nil || !ok {
			return freed, err
		}
		if !stands { // a pack beside this has replaced something the proof read
			if tries++; tries == proofTries {
				return freed, errProofChanging
			}
			if err := prove(todo); err != nil {
				return freed, err
			}
			continue
		}
		todo = todo[len(group):]
	}
	return freed, nil
}

// isPacked is whether r is what pack made its object, a delta.
func isPacked(r *Recipe) bool {
	return r.Meta != nil && (r.Meta.Analyzer == metaDelta || r.Meta.Analyzer == metaChunks)
}

// inTheWay is what d, which c found not to build, builds with once stored whole: deltas whose bases
// do not build. None if nothing does it, or not in room bytes. c is of no use after.
func (a *Archive) inTheWay(c *buildCheck, d Hash, room int64) ([]Digests, error) {
	var out []Digests
	for {
		stuck := map[Hash]Digests{}
		for _, ws := range c.waits {
			for _, w := range ws {
				if t := w.r.Target; w.left > 0 && c.ok[t.ID] == 0 && t.ID != d && isPacked(w.r) {
					stuck[t.ID] = t.Digests()
				}
			}
		}
		found := false
		for h, w := range stuck {
			if c.ok[h] > 0 { // by one just found
				continue
			}
			b, isDelta, err := a.deltaBase(h)
			if err != nil {
				return nil, err
			}
			if _, later := stuck[b]; isDelta && later { // it may build once its base does
				continue
			}
			if room -= w.Size; room < 0 {
				return nil, nil
			}
			out, found = append(out, w), true
			c.found(h, nil)
		}
		if c.ok[d] > 0 {
			return out, nil
		}
		if !found {
			return nil, nil
		}
	}
}

func (a *Archive) joinRecipe(d Digests, segs [][3]int64, ins []InputSpec, by string) (*Recipe, error) {
	params, err := canonicalJSON(map[string]any{"segments": segs})
	if err != nil {
		return nil, err
	}
	return &Recipe{Schema: SchemaVersion, Target: TargetOf(d), Op: spliceOp.String(), Params: params, Inputs: ins, Meta: &Meta{Analyzer: by, Tool: a.tool}}, nil
}

// checkTries is how often freeParts checks what d builds from without the write lock, the store
// changing under it, before it does with it.
const checkTries = 3

var errProofChanging = errors.New("reassemble: join: what the parts are built from kept changing: join them again when less is going on")

// headWriter keeps the first headSize bytes written.
type headWriter struct{ b []byte }

func (w *headWriter) Write(p []byte) (int, error) {
	w.b = append(w.b, p[:min(len(p), headSize-len(w.b))]...)
	return len(p), nil
}
