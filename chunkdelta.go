package reassemble

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/W-Floyd/go-reassemble/internal/anchors"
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
	// DefaultChunkMin is the size from which a target is diffed in chunks: where pack's
	// probe began (WithDeltaProbe), which chunks replace.
	DefaultChunkMin = 256 << 20

	// A window is ±1 chunk around where most of the chunk's anchors found in the base say it
	// sits; regions of the rest are added, padded, while the window stays under windowMax
	// chunks. Matches whose shifts differ by under windowJoin are one placement.
	windowJoin = 64 << 10
	windowPad  = 32 << 10
	windowSpan = 1 << 10 // base bytes a match is taken to cover
	windowMax  = 4
)

// Meta.Analyzer of a chunked delta's recipes: deltaDepth follows them to the pair's base.
const (
	metaDelta  = "delta"
	metaChunks = "delta-chunks" // the target, a splice of its chunks
	metaChunk  = "delta-chunk"  // a chunk, a delta of its window
	metaWindow = "delta-window" // a chunk's base, a splice of the pair's base
)

var spliceOp = OpID{Name: "splice", Version: 1}

// WithDeltaChunks sets the size from which pack diffs a target in chunks (DefaultChunkMin); 0
// diffs every target whole.
func WithDeltaChunks(n int64) Option { return func(a *Archive) { a.chunkMin = n } }

// anchorPoints returns h's stored anchors, nil if none.
func (a *Archive) anchorPoints(h Hash) ([]int, []uint64, error) {
	b, err := a.store.Signature(h)
	if err != nil || len(b) <= 2*minhash.Size {
		return nil, nil, err
	}
	offs, keys, err := anchors.Decode(b[2*minhash.Size:])
	if err != nil {
		return nil, nil, nil
	}
	return offs, keys, nil
}

// chunkable is whether a target of d is diffed in chunks against base: from the chunk size,
// or smaller if it is already a window's base, so that its own dependents' windows stay
// cheap to read; and only against a base whose ranges build without building it whole,
// which every window would otherwise do.
func (a *Archive) chunkable(d Digests, base *node) bool {
	if a.chunkMin <= 0 || d.Size < 2*deltaChunk || d.Size < screenMin {
		return false
	}
	if _, ok := a.reg.Op(spliceOp); !ok || !rangeCheap(base) {
		return false
	}
	return d.Size >= a.chunkMin || a.windowBase(d.ID)
}

// rangeCheap is whether n's ranges are read without building it whole.
func rangeCheap(n *node) bool {
	if n.blob || n.held != nil || n.provisional {
		return true
	}
	if n.recipe == nil {
		return false
	}
	if _, ok := n.op.(Ranged); !ok {
		return false
	}
	for _, c := range n.inputs {
		if c != nil && !rangeCheap(c) {
			return false
		}
	}
	return true
}

// windowBase is whether h is the base of a chunked delta's window.
func (a *Archive) windowBase(h Hash) bool {
	ps, err := a.store.Parents(h)
	if err != nil {
		return false
	}
	for _, p := range ps {
		rs, err := a.store.Recipes(p)
		if err != nil {
			continue
		}
		for _, r := range rs {
			if r.Meta != nil && r.Meta.Analyzer == metaWindow {
				return true
			}
		}
	}
	return false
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

// chunkMemory is about what one chunk's diff holds: its window, the chunk, the differ's own.
func (a *Archive) chunkMemory() int64 {
	const win = windowMax * deltaChunk
	return win + deltaChunk + a.encodeMemory(win, deltaChunk)
}

// chunkWorkers is how many chunks of a pair diff at once: a core each, as many as the delta
// memory budget holds beside target and base.
func (a *Archive) chunkWorkers(t, base int64) int64 {
	fit := (a.deltaBudget - t - base) / a.chunkMemory()
	return max(1, min(int64(runtime.GOMAXPROCS(0)), (t+deltaChunk-1)/deltaChunk, fit))
}

// placeWindows places each deltaChunk of a target of tLen bytes in a base of bLen, from both
// sides' anchors: a chunk with none found in the base, at its position scaled by the sizes.
func placeWindows(bOffs []int, bKeys []uint64, tOffs []int, tKeys []uint64, bLen, tLen int) [][][2]int {
	at := make(map[uint64]int, len(bKeys))
	for i, k := range bKeys {
		if _, ok := at[k]; !ok {
			at[k] = bOffs[i]
		}
	}
	var ms []match // in target order
	for i, k := range tKeys {
		if b, ok := at[k]; ok {
			ms = append(ms, match{tOffs[i], b})
		}
	}
	out := make([][][2]int, (tLen+deltaChunk-1)/deltaChunk)
	j := 0
	for c := range out {
		off, end := c*deltaChunk, min(tLen, (c+1)*deltaChunk)
		for j < len(ms) && ms[j].t < off {
			j++
		}
		k := j
		for k < len(ms) && ms[k].t < end {
			k++
		}
		out[c] = placeWindow(ms[j:k], off, end, bLen, tLen)
	}
	return out
}

type match struct{ t, b int } // an anchor at target offset t is at base offset b

// placeWindow is the base ranges, in order, a chunk [off, end) is diffed against.
func placeWindow(ms []match, off, end, bLen, tLen int) [][2]int {
	if len(ms) == 0 {
		// Centred where the chunk sits scaled by the sizes, a chunk either side, no wider than
		// windowMax chunks: a base much larger than the target scales it wide.
		lo, hi := int(int64(off)*int64(bLen)/int64(tLen)), int(int64(end)*int64(bLen)/int64(tLen))
		mid, half := (lo+hi)/2, min((hi-lo)/2+deltaChunk, windowMax*deltaChunk/2)
		lo, hi = max(0, mid-half), min(bLen, mid+half)
		if lo == hi { // a chunk past the end of a base that holds none of the target's anchors
			lo = max(0, bLen-windowMax*deltaChunk)
		}
		return [][2]int{{lo, hi}}
	}
	in := slices.Clone(ms)
	slices.SortFunc(in, func(x, y match) int { return (x.b - x.t) - (y.b - y.t) })
	type group struct{ shift, n, lo, hi int }
	var gs []group
	for _, m := range in {
		d := m.b - m.t
		if k := len(gs) - 1; k >= 0 && d-gs[k].shift <= windowJoin {
			gs[k].n++
			gs[k].lo, gs[k].hi = min(gs[k].lo, m.b), max(gs[k].hi, m.b+windowSpan)
			continue
		}
		gs = append(gs, group{d, 1, m.b, m.b + windowSpan})
	}
	slices.SortStableFunc(gs, func(x, y group) int { return y.n - x.n })
	top := gs[0]
	out := [][2]int{{max(0, off+top.shift-deltaChunk), min(bLen, end+top.shift+deltaChunk)}}
	total := out[0][1] - out[0][0]
	for _, g := range gs[1:] {
		r := [2]int{max(0, g.lo-windowPad), min(bLen, g.hi+windowPad)}
		if total+r[1]-r[0] > windowMax*deltaChunk {
			break
		}
		out = append(out, r)
		total += r[1] - r[0]
	}
	slices.SortFunc(out, func(x, y [2]int) int { return x[0] - y[0] })
	merged := out[:1]
	for _, r := range out[1:] {
		if k := len(merged) - 1; r[0] <= merged[k][1] {
			merged[k][1] = max(merged[k][1], r[1])
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

// chunkDelta is one chunk's patch against its window.
type chunkDelta struct {
	win    [][2]int
	patch  []byte
	params any
}

// diffChunks diffs the chunks idx of target against their windows of base, into out, on up
// to workers goroutines. base and target are only read.
func (a *Archive) diffChunks(ctx context.Context, differ Differ, base, target []byte, wins [][][2]int, idx []int, out []chunkDelta, workers int) error {
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(workers)
	for _, i := range idx {
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				return err
			}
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
			p, params, err := differ.Diff(w, target[off:end])
			if err != nil {
				return fmt.Errorf("chunk %d: %w", i, err)
			}
			out[i] = chunkDelta{wins[i], p, params}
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

// checkFound builds f's target through p, its patches held in memory and its parts planned
// as if stored, and reports whether it built.
func (a *Archive) checkFound(ctx context.Context, p *planner, f *deltaFound) error {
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
	_, err = a.run(ctx, n, io.Discard)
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
	wins := placeWindows(bOffs, bKeys, tOffs, tKeys, len(baseBytes), len(target))
	*anchorTime += time.Since(t)
	ds := make([]chunkDelta, len(wins))
	workers := int(a.chunkWorkers(d.Size, base.size))
	sample := spread(len(wins), 2*probeSlices)
	c := chunked{chunks: len(wins)}
	t = time.Now()
	err := a.diffChunks(ctx, differ, baseBytes, target, wins, sample, ds, workers)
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
	err = a.diffChunks(ctx, differ, baseBytes, target, wins, rest, ds, workers)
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
