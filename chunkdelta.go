package reassemble

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/W-Floyd/go-reassemble/internal/anchors"
	"github.com/W-Floyd/go-reassemble/internal/chunkwin"
	"github.com/W-Floyd/go-reassemble/internal/minhash"
)

// A large target is diffed in chunks, each against a window of its base placed by anchors,
// and stored as a splice@1 of the chunks, each an hdiffpatch@1 (the differ's op) of its
// window, a splice@1 of base ranges: the chunks diff in parallel, in memory bounded by the
// chunk rather than the pair, and a range of the target builds from its chunks' windows, not
// the whole base. See docs/plan.md, "Chunked deltas, placed by anchors".
const (
	// deltaChunk is the target bytes a chunk covers. On Go release pairs (spike/chunkdelta)
	// 1 and 4 MiB chunks made deltas within 3% of each other; 4 MiB makes a quarter of the
	// recipes.
	deltaChunk = 4 << 20
	// DefaultChunkMin is the size from which a target is diffed in chunks: a few chunks, below
	// which a split saves nothing. On the trial store, rechunking whole deltas from 16 MiB made
	// them 2.8% larger (95.5 vs 92.9 MB, 66 targets).
	DefaultChunkMin = 16 << 20

	// A window is windowMargin either side of where most of the chunk's anchors found in the
	// base say it sits; one with none, at most windowMax chunks (chunkwin.Place).
	// Four trial pairs, 0.6-2.0 GB (_scratch/chunkbench, 16 chunks at once, 40-thread Xeon):
	//
	//	margin    delta     CPU      base read
	//	whole     381.5 MB  3,405 s  1x
	//	4 MiB     384.7 MB  2,730 s  3.0-3.7x
	//	1 MiB     382.7 MB  1,831 s  1.6-2.9x
	//	256 KiB   381.9 MB  1,670 s  1.2-2.6x
	//	64 KiB    381.8 MB  1,663 s  1.1-2.5x
	//
	// 256 KiB leaves room for a placement a little off for no measurable cost.
	windowMargin = 256 << 10
	windowMax    = 4
)

// Meta.Analyzer of a chunked delta's recipes: deltaDepth follows them to the pair's base.
const (
	metaDelta  = "delta"
	metaChunks = "delta-chunks" // the target, a splice of its chunks
	metaChunk  = "delta-chunk"  // a chunk, a delta of its window
	metaWindow = "delta-window" // a chunk's base, a splice of the pair's base
)

// StorageOnly reports whether r is one of pack's, its target as it was, kept as a delta, or one
// of a file joined from its parts, or of a part.
func (r *Recipe) StorageOnly() bool {
	if r.Meta == nil {
		return false
	}
	switch r.Meta.Analyzer {
	case metaDelta, metaChunks, metaChunk, metaWindow, metaJoin, metaPart:
		return true
	}
	return false
}

var spliceOp = OpID{Name: "splice", Version: 1}

// WithDeltaChunks sets the size from which pack diffs a target in chunks (DefaultChunkMin); 0
// diffs every target whole.
func WithDeltaChunks(n int64) Option { return func(a *Archive) { a.SetDeltaChunks(n) } }

// SetDeltaChunks changes WithDeltaChunks's while the archive is in use, for packs begun after it.
func (a *Archive) SetDeltaChunks(n int64) { a.setPack(func(s *packSettings) { s.chunkMin = n }) }

// anchorPoints returns h's stored anchors, nil if none: beside its signature, or after the
// minhashes in one written before they were apart.
func (a *Archive) anchorPoints(h Hash) ([]int, []uint64, error) {
	b, err := a.store.SignatureAnchors(h)
	if err == nil && b == nil {
		if b, err = a.store.Signature(h); len(b) > 2*minhash.Size {
			b = b[2*minhash.Size:]
		} else {
			b = nil
		}
	}
	if err != nil || b == nil {
		return nil, nil, err
	}
	offs, keys, err := anchors.Decode(b)
	if err != nil {
		return nil, nil, nil
	}
	return offs, keys, nil
}

// chunkable is whether a target of d is diffed in chunks against base: from the chunk size,
// or smaller if it is already a window's base, so that its own dependents' windows stay
// cheap to read; and only against a base whose ranges build without building it whole,
// which every window would otherwise do.
func (a *Archive) chunkable(set packSettings, d Digests, base *node) bool {
	return a.chunkSized(set, d, a.windowBase) && rangeCheap(base)
}

// chunkSized is chunkable whatever the base, windowBase telling what is already a window's.
func (a *Archive) chunkSized(set packSettings, d Digests, windowBase func(Hash) bool) bool {
	if set.chunkMin <= 0 || d.Size < 2*deltaChunk || d.Size < screenMin {
		return false
	}
	if _, ok := a.reg.Op(spliceOp); !ok {
		return false
	}
	return d.Size >= set.chunkMin || windowBase(d.ID)
}

// rangeCheap is whether n's ranges are read without building it whole. A chunk of a chunked
// delta is built whole, but it is a chunk at most, from its window.
func rangeCheap(n *node) bool { return rangeCheapBut(n, map[*node]bool{}) }

// isChunk is whether n is built as a chunk of a chunked delta.
func isChunk(n *node) bool {
	return n.recipe != nil && n.recipe.Meta != nil && n.recipe.Meta.Analyzer == metaChunk && n.size <= deltaChunk
}

// rangeCheapBut is rangeCheap, taking those in seen to be: one that is not ends the walk.
func rangeCheapBut(n *node, seen map[*node]bool) bool {
	if seen[n] {
		return true
	}
	seen[n] = true
	if n.blob || n.isHeld() || n.provisional {
		return true
	}
	if n.recipe == nil {
		return false
	}
	if _, ok := n.op.(Ranged); !ok && !isChunk(n) {
		return false
	}
	for _, c := range n.inputs {
		if c != nil && !rangeCheapBut(c, seen) {
			return false
		}
	}
	return true
}

// windowBase is whether h is the base of a chunked delta's window.
func (a *Archive) windowBase(h Hash) bool {
	for range a.windowsOf(h) {
		return true
	}
	return false
}

// windowsOf are the windows of chunked deltas whose base is h.
func (a *Archive) windowsOf(h Hash) iter.Seq[Hash] {
	return func(yield func(Hash) bool) { a.eachWindow(h, yield) }
}

func (a *Archive) eachWindow(h Hash, yield func(Hash) bool) {
	ps, err := a.store.Parents(h)
	if err != nil {
		return
	}
	// Containers listing h are no windows, and their recipes the costly ones to decode.
	lists := map[Hash]bool{}
	if mi, ok := a.store.(MemberIndex); ok {
		ms, _ := mi.MembershipsOf(h)
		for _, m := range ms {
			lists[m.Container] = true
		}
	}
	for _, p := range ps {
		if lists[p] {
			continue
		}
		rs, err := a.store.Recipes(p)
		if err != nil {
			continue
		}
		if recipeBy(rs, metaWindow) != nil && !yield(p) {
			return
		}
	}
}

// recipeBy is the first of rs by analyzer, nil if none is.
func recipeBy(rs []*Recipe, analyzer string) *Recipe {
	for _, r := range rs {
		if r.Meta != nil && r.Meta.Analyzer == analyzer {
			return r
		}
	}
	return nil
}

// windowedNote holds the objects (hex) whose blob is kept beside a recipe for windowsNeed.
const windowedNote = "reassemble.windowed"

// windowsNeed is whether h's blob is to stay although a recipe builds h: chunked deltas are read
// by windows of it, and without the blob each window would build h whole.
func (a *Archive) windowsNeed(ctx context.Context, h Hash) (bool, error) {
	if need, err := a.windowsRead(ctx, h, map[Hash]bool{}); err != nil || !need {
		return false, err
	}
	p := a.plannerFor(ctx)
	p.without = &h
	n, err := p.plan(h)
	if err != nil { // free finds that too, and keeps the blob
		return false, ctx.Err()
	}
	return !rangeCheap(n), nil
}

// windowsRead is whether an object that only a chunked delta builds is read through windows of
// h, by way of any number of deltas. One an analyzer has decomposed since is not, but windows of
// it may be: its delta stays the cheaper to read them from.
func (a *Archive) windowsRead(ctx context.Context, h Hash, seen map[Hash]bool) (bool, error) {
	for w := range a.windowsOf(h) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		chunks, err := a.store.Parents(w)
		if err != nil {
			return false, err
		}
		for _, c := range chunks {
			targets, err := a.store.Parents(c)
			if err != nil {
				return false, err
			}
			for _, t := range targets {
				if seen[t] {
					continue
				}
				seen[t] = true
				rs, err := a.store.Recipes(t)
				if err != nil {
					return false, err
				}
				delta := recipeBy(rs, metaChunks)
				if delta == nil {
					continue
				}
				if _, err := a.store.BlobSize(t); err == nil {
					continue
				} else if !errors.Is(err, ErrNotFound) {
					return false, err
				}
				if !slices.ContainsFunc(rs, func(r *Recipe) bool { return outdatesDelta(r, delta) && !a.isProvisional(r, false) }) {
					return true, nil
				}
				if need, err := a.windowsRead(ctx, t, seen); err != nil || need {
					return need, err
				}
			}
		}
	}
	return false, nil
}

// keepWindowed is windowsNeed, noting h for freeWindowed if so.
func (a *Archive) keepWindowed(ctx context.Context, h Hash) (bool, error) {
	need, err := a.windowsNeed(ctx, h)
	if err != nil || !need {
		return false, err
	}
	a.logf("%s: decomposed, but keeping the blob: deltas are read by ranges of it", h)
	return true, a.store.AddNote(windowedNote, []string{h.String()})
}

// freeWindowed deletes the blobs keepWindowed kept that no window needs any more.
func (a *Archive) freeWindowed(ctx context.Context, rep *RescanReport) error {
	if a.keepBlobs {
		return nil
	}
	kept, err := a.store.Note(windowedNote)
	if err != nil {
		return err
	}
	for _, v := range kept {
		h, err := ParseHash(v)
		if err != nil {
			return err
		}
		if err := func() error {
			defer claimObject(a, h).release()
			size, err := a.store.BlobSize(h)
			gone := errors.Is(err, ErrNotFound)
			if err != nil && !gone {
				return err
			}
			if !gone {
				if need, err := a.windowsNeed(ctx, h); err != nil || need {
					return err
				}
			}
			freed := false
			if err := a.batch(func(a *Archive) error {
				if err := a.store.DeleteNote(windowedNote, v); err != nil || gone {
					return err
				}
				return a.freeOpened(ctx, h, "", &freed)
			}); err != nil {
				return err
			}
			if freed {
				rep.Trashed += size
			}
			return nil
		}(); err != nil {
			return err
		}
	}
	return nil
}

// chunkedMemory is about what a chunked search holds: target and base, and a chunk's diff
// on each worker; or building the base, or measuring the target alone if that takes more.
func (a *Archive) chunkedMemory(t, base int64, build int64) int64 {
	chunks := a.chunkWorkers(t, base) * a.chunkMemory()
	alone := int64(0)
	if _, ok := a.reg.Differ().(AloneSizer); !ok {
		alone = t + a.encodeMemory(0, t)
	}
	return max(t+base+max(build, chunks), alone)
}

// chunkMemory is about what one chunk's diff holds: its window, the chunk, the differ's own,
// on one thread if the differ can be told.
func (a *Archive) chunkMemory() int64 {
	const win = windowMax * deltaChunk
	if td, ok := a.reg.Differ().(ThreadedDiffer); ok {
		return win + deltaChunk + td.EncodeMemoryThreads(win, deltaChunk, 1)
	}
	return win + deltaChunk + a.encodeMemory(win, deltaChunk)
}

// chunkWorkers is how many chunks of a pair diff at once: as many as the archive works on
// (WithConcurrency), and the delta memory budget holds beside target and base.
func (a *Archive) chunkWorkers(t, base int64) int64 {
	fit := (a.deltaBudget - t - base) / a.chunkMemory()
	return max(1, min(int64(a.jobs), (t+deltaChunk-1)/deltaChunk, fit))
}

// chunkDelta is one chunk's patch against its window.
type chunkDelta struct {
	win    [][2]int
	patch  []byte
	params any
}

// diffChunks diffs the chunks idx of target against their windows of base, into out, on up
// to workers goroutines. base and target are only read.
func (a *Archive) diffChunks(ctx context.Context, differ Differ, base, target []byte, wins [][][2]int, idx []int, out []chunkDelta, workers int, t *Task, cm *chunkMap) error {
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(workers)
	for _, i := range idx {
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				return err
			}
			cm.set(i, ChunkActive)
			n := 0
			for _, r := range wins[i] {
				n += r[1] - r[0]
			}
			w, free := a.alloc(int64(n))
			defer free()
			at := 0
			for _, r := range wins[i] {
				at += copy(w[at:], base[r[0]:r[1]])
			}
			// A chunk is part of target, never the whole: Diff copies it, rather than
			// scrambling it as it would memory its differ allocated.
			off, end := i*deltaChunk, min(len(target), (i+1)*deltaChunk)
			var p []byte
			var params any
			var err error
			if td, ok := differ.(ThreadedDiffer); ok {
				p, params, err = td.DiffThreads(w, target[off:end], 1)
			} else {
				p, params, err = differ.Diff(w, target[off:end])
			}
			if err != nil {
				return fmt.Errorf("chunk %d: %w", i, err)
			}
			out[i] = chunkDelta{wins[i], p, params}
			t.Add(1)
			cm.keep(i, int64(len(p)))
			return nil
		})
	}
	return g.Wait()
}

// spread is k indices of n, spread from the first to the last.
func spread(n, k int) []int {
	if k >= n {
		k = n
	}
	var out []int
	for i := range k {
		j := 0
		if k > 1 {
			j = (n - 1) * i / (k - 1)
		}
		if len(out) == 0 || out[len(out)-1] != j {
			out = append(out, j)
		}
	}
	return out
}

// heldPatch is a delta's patch, stored before the recipes naming it.
type heldPatch struct {
	id Hash
	b  []byte
}

// chunkRecipes are the recipes building a target from its chunk deltas against base: the
// windows' and chunks', in the order they can be stored, with their targets' heads, and the
// target's; and the patches.
func (a *Archive) chunkRecipes(d Digests, base *node, baseBytes, target []byte, ds []chunkDelta, op OpID) (top *Recipe, parts []*Recipe, heads []Hash, patches []heldPatch, err error) {
	meta := func(an string) *Meta { return &Meta{Analyzer: an, Tool: a.tool} }
	seen, held := map[Hash]bool{}, map[Hash]bool{}
	// Recorded under its head as ingest records what it stores, so that ingest finds it.
	add := func(r *Recipe, head Hash) {
		if !seen[r.Target.ID] {
			seen[r.Target.ID] = true
			parts = append(parts, r)
			heads = append(heads, head)
		}
	}
	baseRef := RefTo(base.hash, base.size)
	var inputs []InputSpec
	var segs [][3]int64
	index := map[Hash]int{}
	for i, c := range ds {
		off, end := i*deltaChunk, min(len(target), (i+1)*deltaChunk)
		chunk := Digests{a.id.Sum(target[off:end]), int64(end - off)}
		win := baseRef
		if len(c.win) > 1 || c.win[0] != [2]int{0, len(baseBytes)} {
			h, hd := a.id.New(), a.newHeadDigester()
			var n int64
			var ws [][3]int64
			for _, r := range c.win {
				h.Write(baseBytes[r[0]:r[1]])
				hd.Write(baseBytes[r[0]:r[1]])
				n += int64(r[1] - r[0])
				ws = append(ws, [3]int64{0, int64(r[0]), int64(r[1] - r[0])})
			}
			var id Hash
			copy(id[:], h.Sum(nil))
			win = RefTo(id, n)
			params, err := canonicalJSON(map[string]any{"segments": ws})
			if err != nil {
				return nil, nil, nil, nil, err
			}
			if id != chunk.ID {
				add(&Recipe{Schema: SchemaVersion, Target: TargetOf(Digests{id, n}), Op: spliceOp.String(), Params: params, Inputs: []InputSpec{baseRef}, Meta: meta(metaWindow)}, hd.Sum())
			}
		}
		if win.Ref.ID != chunk.ID {
			params, err := canonicalJSON(c.params)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			pid := a.id.Sum(c.patch)
			if !held[pid] {
				held[pid] = true
				patches = append(patches, heldPatch{pid, c.patch})
			}
			hd := a.newHeadDigester()
			hd.Write(target[off:end])
			add(&Recipe{Schema: SchemaVersion, Target: TargetOf(chunk), Op: op.String(), Params: params,
				Inputs: []InputSpec{win, RefTo(pid, int64(len(c.patch)))}, Meta: meta(metaChunk)}, hd.Sum())
		}
		if chunk.ID == d.ID || win.Ref.ID == d.ID {
			return nil, nil, nil, nil, fmt.Errorf("chunk %d is the target itself", i)
		}
		k, ok := index[chunk.ID]
		if !ok {
			k = len(inputs)
			index[chunk.ID] = k
			inputs = append(inputs, RefTo(chunk.ID, chunk.Size))
		}
		segs = append(segs, [3]int64{int64(k), 0, chunk.Size})
	}
	params, err := canonicalJSON(map[string]any{"segments": segs})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	top = &Recipe{Schema: SchemaVersion, Target: TargetOf(d), Op: spliceOp.String(), Params: params, Inputs: inputs, Meta: meta(metaChunks)}
	return top, parts, heads, patches, nil
}

func canonicalJSON(v any) (json.RawMessage, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return Canonical(b)
}

// dropHad drops from f the parts whose objects its base is itself built through (a window of
// X, where X's first chunk is a patch against those very bytes): they are had without f, and a
// recipe for them from the base would need itself. f.had is what it dropped.
func (f *deltaFound) dropHad(p *planner) error {
	base, err := p.plan(f.base)
	if err != nil {
		return err
	}
	through := map[Hash]*node{}
	seen := map[*node]bool{}
	var walk func(n *node)
	walk = func(n *node) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		through[n.hash] = n
		for _, c := range n.inputs {
			walk(c)
		}
	}
	walk(base)
	if through[f.rec.Target.ID] != nil {
		return fmt.Errorf("its base %s is built through it", f.base)
	}
	var parts []*Recipe
	var heads []Hash
	read := map[Hash]bool{}
	reads := func(r *Recipe) {
		for _, in := range r.Inputs {
			if in.Ref != nil {
				read[in.Ref.ID] = true
			}
		}
	}
	for i, r := range f.parts {
		if n := through[r.Target.ID]; n != nil {
			f.had = append(f.had, r.Target.ID)
			p.memo[n.hash] = n
			continue
		}
		parts, heads = append(parts, r), append(heads, f.heads[i])
		reads(r)
	}
	if len(f.had) == 0 {
		return nil
	}
	reads(f.rec)
	f.parts, f.heads = parts, heads
	f.patches = slices.DeleteFunc(f.patches, func(pt heldPatch) bool { return !read[pt.id] })
	f.size = 0
	for _, pt := range f.patches {
		f.size += int64(len(pt.b))
	}
	return nil
}

// checkFound builds f's target through p, its patches held in memory and its parts planned
// as if stored, and reports whether it built. It drops parts not needed (dropHad).
func (a *Archive) checkFound(ctx context.Context, p *planner, f *deltaFound) error {
	if err := f.dropHad(p); err != nil {
		return err
	}
	type was struct {
		n   *node
		had bool
	}
	saved := map[Hash]was{}
	set := func(h Hash, n *node) {
		if _, ok := saved[h]; !ok {
			prev, had := p.memo[h]
			saved[h] = was{prev, had}
		}
		p.memo[h] = n
	}
	defer func() {
		for h, w := range saved {
			if w.had {
				p.memo[h] = w.n
			} else {
				delete(p.memo, h)
			}
		}
	}()
	if base, err := p.plan(f.base); err == nil {
		set(f.base, a.bytesOf(ctx, base))
	}
	for _, pt := range f.patches {
		set(pt.id, &node{hash: pt.id, size: int64(len(pt.b)), held: io.NewSectionReader(bytes.NewReader(pt.b), 0, int64(len(pt.b)))})
	}
	for _, r := range f.parts {
		n, err := p.planRecipe(r)
		if err != nil {
			return err
		}
		set(r.Target.ID, n)
	}
	n, err := p.planRecipe(f.rec)
	if err != nil {
		return err
	}
	vctx, vt := a.withTask(ctx, "verify", f.rec.Target.ID.String(), f.rec.Target.Size)
	defer vt.End()
	_, err = a.run(vctx, n, &taskWriter{io.Discard, vt})
	return err
}

// chunked is what diffInChunks made of a pair.
type chunked struct {
	found  *deltaFound // nil if the sample was not worth going on
	ratio  float64     // the sample chunks' patches, of the chunks alone
	chunks int
}

// diffInChunks diffs target against base in chunks: first a sample spread over it, given
// up if its patches keep more than probeWorth of the chunks alone, as probe's slices; then
// the rest. base and target are only read.
func (a *Archive) diffInChunks(ctx context.Context, differ Differ, d Digests, base *node, baseBytes, target []byte, bOffs []int, bKeys []uint64, tOffs []int, tKeys []uint64, diffTime, anchorTime *time.Duration) (chunked, error) {
	t := time.Now()
	wins, by := chunkwin.Place(bOffs, bKeys, tOffs, tKeys, len(baseBytes), len(target), deltaChunk, windowMargin, windowMax*deltaChunk)
	*anchorTime += time.Since(t)
	ds := make([]chunkDelta, len(wins))
	_, ct := a.countTask(ctx, "chunks", base.hash.String(), "windows", int64(len(wins)))
	defer ct.End()
	cm := newChunkMap()
	for i := range wins {
		cm.add(int64(min(len(target)-i*deltaChunk, deltaChunk)))
	}
	cm.against(base.size, wins, by)
	ct.setChunks(cm)
	workers := int(a.chunkWorkers(d.Size, base.size))
	sample := spread(len(wins), 2*probeSlices)
	c := chunked{chunks: len(wins)}
	t = time.Now()
	err := a.diffChunks(ctx, differ, baseBytes, target, wins, sample, ds, workers, ct, cm)
	var patch, alone int64
	for _, i := range sample {
		if err != nil {
			break
		}
		var n int64
		n, err = a.aloneSize(differ, target[i*deltaChunk:min(len(target), (i+1)*deltaChunk)])
		patch, alone = patch+int64(len(ds[i].patch)), alone+n
	}
	*diffTime += time.Since(t)
	if err != nil {
		return c, err
	}
	if c.ratio = float64(patch) / float64(max(alone, 1)); c.ratio > probeWorth {
		return c, nil
	}
	var rest []int
	for i := range wins {
		if !slices.Contains(sample, i) {
			rest = append(rest, i)
		}
	}
	t = time.Now()
	err = a.diffChunks(ctx, differ, baseBytes, target, wins, rest, ds, workers, ct, cm)
	*diffTime += time.Since(t)
	if err != nil {
		return c, err
	}
	top, parts, heads, patches, err := a.chunkRecipes(d, base, baseBytes, target, ds, differ.Op())
	if err != nil {
		return c, err
	}
	var size int64
	for _, p := range patches {
		size += int64(len(p.b))
	}
	c.found = &deltaFound{rec: top, parts: parts, heads: heads, patches: patches, base: base.hash, size: size}
	return c, nil
}

// aloneSize is b compressed on its own, as the differ would store it with no base.
func (a *Archive) aloneSize(differ Differ, b []byte) (int64, error) {
	if as, ok := differ.(AloneSizer); ok {
		return as.AloneSize(bytes.NewReader(b), int64(len(b)))
	}
	p, _, err := differ.Diff(nil, b)
	return int64(len(p)), err
}

// triedRechunk is the hint kind rechunk records a whole delta it kept under.
const triedRechunk = "#rechunk"

// A target's chunks may be rechunkWorth of its whole patch, and rechunkHeader a chunk more,
// and replace it: a range of a chunked delta builds a chunk or two, of a whole delta, its
// base whole. The header is about what a chunk's patch holds whatever its content. On the
// trial store's 15 whole deltas from 16 MiB that 1.05 kept, 1.2 chunks 9 for 8.4 MB more
// (67.7 to 76.1); the rest lose 30% to 11x, content scattered past any one window.
const (
	rechunkWorth  = 1.2
	rechunkHeader = 128
)

// rechunk diffs again in chunks each target stored as a whole delta that pack would now
// chunk (chunkable: made before WithDeltaChunks was lowered), and replaces the whole
// delta's recipe with them if they are within rechunkWorth of its patch, which gc then
// removes. One kept whole is recorded against its base, and not tried again until that
// changes. A rechunk reads only its target and base, a blob or ranges of blobs, and changes
// only its target's recipes: none changes another's base, so they run at once.
func (pk *packer) rechunk(ctx context.Context) error {
	a := pk.a
	if pk.set.chunkMin <= 0 {
		return nil
	}
	type whole struct {
		d    Digests
		base Hash
	}
	var ws []whole
	seen := map[whole]bool{}
	windows := map[Hash]bool{} // bases of chunked deltas' windows
	var pass *progress
	total := func(n int64) { pass = newPassProgress(a, "finding rechunks", "recipes", n) }
	if _, ok := a.store.(RecipeSummarizer); !ok {
		total(0)
	}
	err := a.eachSummary(ctx, total, func(r *RecipeSummary) error {
		pass.add()
		switch {
		case r.Meta == nil:
		case r.Meta.Analyzer == metaWindow:
			for _, ref := range r.Refs {
				if ref != nil {
					windows[ref.ID] = true
				}
			}
		case r.Meta.Analyzer == metaDelta && len(r.Refs) >= 2 && r.Refs[0] != nil:
			if w := (whole{Digests(r.Target), r.Refs[0].ID}); !seen[w] {
				seen[w] = true
				ws = append(ws, w)
			}
		}
		return nil
	})
	if pass != nil {
		pass.stop()
	}
	if err != nil {
		return err
	}
	ws = slices.DeleteFunc(ws, func(w whole) bool {
		return !a.chunkSized(pk.set, w.d, func(h Hash) bool { return windows[h] })
	})
	if len(ws) == 0 {
		return nil
	}
	type cand struct {
		r    *Recipe
		key  string
		p    *planner
		base *node
	}
	found := make([]*cand, len(ws))
	if err := func() error {
		var ids []Hash
		for _, w := range ws {
			ids = append(ids, w.d.ID)
		}
		prog := newCountProgress(a, "choosing rechunks", ids)
		defer prog.stop()
		g, gctx := errgroup.WithContext(ctx)
		g.SetLimit(a.jobs)
		for i, w := range ws {
			g.Go(func() (err error) {
				if err := gctx.Err(); err != nil {
					return err
				}
				prog.begin(w.d.ID)
				defer prog.end(w.d.ID)
				// The allowance is in the key: raised, what it kept whole is tried again.
				key := fmt.Sprintf("%s worth %g", deltaKey(a.reg.Differ().Op(), []Hash{w.base}), rechunkWorth)
				tried, err := a.store.Tried(w.d.ID, triedRechunk)
				if err != nil || slices.Contains(tried, key) {
					return err
				}
				p := a.plannerFor(ctx)
				base, err := p.plan(w.base)
				if err != nil || !rangeCheap(base) {
					return gctx.Err()
				}
				rs, err := a.store.Recipes(w.d.ID)
				for _, r := range rs {
					if r.Meta != nil && r.Meta.Analyzer == metaDelta && len(r.Inputs) >= 2 && r.Inputs[0].Ref != nil && r.Inputs[0].Ref.ID == w.base {
						found[i] = &cand{r, key, p, base}
						break
					}
				}
				return err
			})
		}
		return g.Wait()
	}(); err != nil {
		return err
	}
	var cands []*cand
	var hs []Hash
	sizes := map[Hash]int64{}
	for _, c := range found {
		if c != nil {
			cands = append(cands, c)
			hs = append(hs, c.r.Target.ID)
			sizes[c.r.Target.ID] = c.r.Target.Size
		}
	}
	if len(cands) == 0 {
		return nil
	}
	prog := newProgress(a, "rechunking", hs, sizes)
	defer prog.stop()
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(a.jobs)
	for _, c := range cands {
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				return err
			}
			prog.begin(c.r.Target.ID)
			defer prog.end(c.r.Target.ID)
			return pk.rechunkOne(gctx, c.p, c.r, c.base, c.key)
		})
	}
	return g.Wait()
}

// rechunkOne is rechunk for one whole delta r, of base.
func (pk *packer) rechunkOne(ctx context.Context, p *planner, r *Recipe, base *node, key string) error {
	a := pk.a
	d := Digests(r.Target)
	tn, err := p.plan(d.ID)
	if err != nil {
		a.logf("%s: rechunk: %v", d.ID, err)
		return nil
	}
	weight := min(a.chunkedMemory(d.Size, base.size, max(a.buildMemory(base), a.buildMemory(tn))), a.deltaBudget)
	release, err := a.budget(ctx, weight)
	if err != nil {
		return err
	}
	defer release()
	start := time.Now()
	build := func(n *node) ([]byte, func(), error) {
		b, free := a.alloc(n.size)
		w := &sliceWriter{b: b}
		_, err := a.runPlanned(ctx, n, w)
		if err == nil && w.n != len(b) {
			err = fmt.Errorf("built %d bytes, want %d", w.n, len(b))
		}
		if err != nil {
			free()
			return nil, nil, err
		}
		return b, free, nil
	}
	target, freeTarget, err := build(tn)
	if err != nil {
		a.logf("%s: rechunk: %v", d.ID, err)
		return nil
	}
	defer freeTarget()
	baseBytes, freeBase, err := build(base)
	if err != nil {
		a.logf("%s: rechunk: base %s: %v", d.ID, base.hash, err)
		return nil
	}
	defer freeBase()
	points := func(h Hash, b []byte) ([]int, []uint64, error) {
		offs, keys, err := a.anchorPoints(h)
		if err == nil && keys == nil {
			offs, keys = anchors.Points(b)
		}
		return offs, keys, err
	}
	tOffs, tKeys, err := points(d.ID, target)
	if err != nil {
		return err
	}
	bOffs, bKeys, err := points(base.hash, baseBytes)
	if err != nil {
		return err
	}
	var diffTime, anchorTime time.Duration
	c, err := a.diffInChunks(ctx, a.reg.Differ(), d, base, baseBytes, target, bOffs, bKeys, tOffs, tKeys, &diffTime, &anchorTime)
	if err != nil {
		a.logf("%s: rechunk against %s: %v", d.ID, base.hash, err)
		return nil
	}
	var whole int64
	for _, in := range r.Inputs[1:] {
		if in.Ref != nil {
			whole += in.Ref.Size
		}
	}
	took := fmt.Sprintf("in %.1fs (diff %.1fs, %d chunks)", time.Since(start).Seconds(), diffTime.Seconds(), c.chunks)
	if c.found == nil || float64(c.found.size) > rechunkWorth*float64(whole)+float64(rechunkHeader*c.chunks) {
		size := int64(-1)
		if c.found != nil {
			size = c.found.size
		}
		a.logf("%s: kept whole: %d bytes, in chunks %d %s", d.ID, whole, size, took)
		pk.mu.Lock()
		defer pk.mu.Unlock()
		return a.batch(func(a *Archive) error { return a.store.AddTried(d.ID, triedRechunk, []string{key}) })
	}
	if err := a.checkFound(ctx, p, c.found); err != nil {
		a.logf("%s: rechunked delta does not rebuild it: %v", d.ID, err)
		return nil
	}
	c.found.took = diffTime
	id, err := r.ID()
	if err != nil {
		return err
	}
	pk.mu.Lock()
	defer pk.mu.Unlock()
	stored := false
	if err := a.batch(func(a *Archive) error {
		stored = false
		if err := a.standsApart(d.ID, c.found); err != nil {
			a.logf("%s: kept whole: %v", d.ID, err)
			return nil
		}
		if err := a.storeDelta(ctx, c.found); err != nil {
			return err
		}
		stored = true
		return a.trashRecipe(d.ID, id, ReasonPacked)
	}); err != nil || !stored {
		return err
	}
	a.logf("%s: rechunked: %d bytes, whole %d %s", d.ID, c.found.size, whole, took)
	pk.rep.Rechunked++
	return nil
}
