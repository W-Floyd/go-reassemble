package reassemble

import (
	"bytes"
	"cmp"
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sync/errgroup"

	"github.com/W-Floyd/go-reassemble/internal/anchors"
	"github.com/W-Floyd/go-reassemble/internal/minhash"
)

const (
	// maxDeltaChain is how many deltas deep a base may already be, as git caps pack deltas.
	maxDeltaChain = 8
	// maxDeltaInput bounds base and target: the differ's suffix array doubles past 2 GiB.
	// The delta memory budget bounds a pair further (searchMemory): at the default 4 GiB,
	// about 600 MB each.
	maxDeltaInput = 2<<30 - 1
	// deltaCandidates is how many of the most recent same-path objects are candidate bases,
	// and how many found by content.
	deltaCandidates = 3
	// deltaWorth is how small a delta must be against the target compressed on its own.
	deltaWorth = 0.5
	// screenMin is the size from which a target is encoded against its best base only, and
	// an object signed and indexed by content: a smaller one is cheap to encode against
	// every candidate, and has too few features (one per 256 bytes) to judge by.
	screenMin = 64 << 10
	// contentSimilar is the least similarity (the greater of the 64- and 32-byte windows')
	// of a base found by content to encode against. Of twelve real pairs, every unrelated one
	// scored 0 at both windows and every related one but one above 0.04. Bases at the
	// target's path are encoded against whatever they score: all nine such pairs made deltas,
	// one scoring 0 at both.
	contentSimilar = 0.02
	// sizeRatio is how many times larger or smaller than the target a base may be. A delta
	// replaces at most the base's bytes, so a far smaller base cannot halve the target; a
	// far larger one costs memory and time by its own size.
	sizeRatio = 8
	// incompressible is how much of itself a target's samples keep at zstd's fastest level,
	// above which it reads as compressed or encrypted (incompressibleTarget). The twelve
	// pairs' targets kept at most 0.78; a 2 GB one at its path with no delta, 1.00.
	incompressible = 0.95
)

// WithDeltaMemory bounds the memory delta searches hold at once, across pack's workers (default 4 GiB), C allocations included. A pair needing more than the
// whole budget is not encoded.
func WithDeltaMemory(n int64) Option {
	return func(a *Archive) { a.deltaBudget, a.deltaMem = n, newMemBudget(n) }
}

// DefaultPassMemory is WithPassMemory's default.
const DefaultPassMemory = 8 << 30

// WithPassMemory bounds what the objects a rescan or join works on at once hold, by estimate: past
// it the next waits, however many WithConcurrency allows. One over all of it goes alone.
func WithPassMemory(n int64) Option {
	return func(a *Archive) { a.passBudget, a.passMem = n, newMemBudget(n) }
}

const (
	// passWeighed is the size from which a pass weighs an object: smaller ones hold little, and there
	// may be millions to plan.
	passWeighed = 16 << 20
	// analyzeHolds is the most an analyzer is taken to hold of an object: those that read all of it
	// refuse larger ones.
	analyzeHolds = 512 << 20
	// weighedInput and weighedInputs bound what passMemory follows of how an object is built:
	// inputs of that size and up, and so many.
	weighedInput  = 1 << 20
	weighedInputs = 1000
)

// passMemory is about what reading h, of size, and analyzing it holds. It is planned lazily, as
// its analysis reads it: a pass asks this of one object at a time, and a whole plan of a file in
// an image of 800,000 objects took 20 s.
func (a *Archive) passMemory(ctx context.Context, h Hash, size int64) int64 {
	if a.passMem == nil || size < passWeighed {
		return 0
	}
	m := min(size, analyzeHolds)
	p := a.plannerFor(ctx)
	p.begin()
	l := &lazyPlan{p: p, looked: map[Hash]looked{}}
	if n, err := l.choose(ctx, h, nil, nil, nil); err == nil { // else the pass says why
		m += a.buildMemoryOf(n, map[*node]int64{}, l.largeInputs(ctx))
	}
	return min(m, a.passBudget)
}

// largeInputs gives buildMemoryOf the inputs passMemory follows, an object's node the same
// wherever it is an input.
func (l *lazyPlan) largeInputs(ctx context.Context) func(*node) []*node {
	nodes := map[Hash]*node{}
	asked := 0
	return func(n *node) []*node {
		out := make([]*node, len(n.inputs))
		var at []int
		var ask []Hash
		for i, in := range n.recipe.Inputs {
			if in.Ref == nil || in.Ref.Size < weighedInput {
				continue
			}
			h := in.Ref.ID
			if _, ok := nodes[h]; !ok {
				if asked == weighedInputs {
					continue
				}
				asked++
				nodes[h] = nil
				ask = append(ask, h)
			}
			at = append(at, i)
		}
		if l.fetch(ctx, ask) != nil {
			return out
		}
		for _, i := range at {
			h := n.recipe.Inputs[i].Ref.ID
			if nodes[h] == nil {
				nodes[h], _ = n.input(ctx, i) // nil if it does not build: the pass says why
			}
			out[i] = nodes[h]
		}
		return out
	}
}

// DefaultDeltaMin is the smallest blob pack makes a delta of (WithDeltaMin). Below it a delta
// saves little and costs a recipe, a patch blob and a build on every read: on a trial store
// (2026-12-18) the 2,985 deltas of targets under 16 KiB replaced 9.5 MB, before compression,
// with 0.4 MB of patches and 0.8 MB of recipe rows, 0.03% of the store; those under 1 KiB saved
// nothing. Such a blob is still a base for others.
const DefaultDeltaMin = 16 << 10

// WithDeltaMin sets the smallest blob pack makes a delta of (DefaultDeltaMin).
func WithDeltaMin(n int64) Option { return func(a *Archive) { a.SetDeltaMin(n) } }

// SetDeltaMin changes WithDeltaMin's while the archive is in use, for packs begun after it.
func (a *Archive) SetDeltaMin(n int64) { a.setPack(func(s *packSettings) { s.deltaMin = n }) }

// WithDeltaProbe sets the size from which a target is probed before its full diff
// (default 256 MiB): probeSlices slices of an eighth of it, spread over the target, are
// diffed against the base, and the pair is dropped if their delta is not worth storing.
func WithDeltaProbe(n int64) Option { return func(a *Archive) { a.probeMin = max(n, probeSlices) } }

// anchorCommon is how many objects may hold an anchor key for it to count in finding a base
// by content: zeros, padding and shared library code recur in many, and say nothing of which
// is a base (spike/baserecall ignored keys held by more than 8 of 279 objects).
const anchorCommon = 8

// Pack drops a pair whose base holds under DefaultAnchorCut of the target's anchors
// (internal/anchors), once its target has DefaultAnchorMin of them, before probing, diffing or
// measuring the target alone. Measured on a trial pack (2026-12-18, two consecutive 45 GB
// releases, 41 min on 16 workers), of its 2,023 pairs with 16 or more target anchors:
//
//	cut   pair time saved     ~wall    deltas lost   bytes they saved
//	0.20  2,056 s (18%)       2.2 min  13             28 MB
//	0.25  2,800 s (25%)       3.0 min  26            133 MB
//	0.30  3,658 s (32%)       4.0 min  36            302 MB (one 156 MB)
//
// 0.25 was chosen for wall time over the 105 MB more than 0.2 loses, most of it one delta
// between 0.22 and 0.23; over 0.5, 709 of 718 pairs made a delta. A target with fewer
// anchors is always diffed: its share says little, and its diff costs little (22,342 such
// pairs, 191 s in all). Measure again with scripts/anchorstats on a pack run at --tune
// anchor-cut=0.
const (
	DefaultAnchorCut = 0.25
	DefaultAnchorMin = 16
)

// WithAnchorCut sets the share of a target's anchors its base must hold to be diffed
// (DefaultAnchorCut); 0 diffs every pair, as when measuring what the cut should be.
func WithAnchorCut(share float64) Option { return func(a *Archive) { a.SetAnchorCut(share) } }

// SetAnchorCut changes WithAnchorCut's while the archive is in use, for packs begun after it. Pairs
// already recorded as making no delta are not searched again.
func (a *Archive) SetAnchorCut(share float64) {
	a.setPack(func(s *packSettings) { s.anchorCut = share })
}

// WithAnchorMin sets the anchors a target needs before WithAnchorCut applies to it
// (DefaultAnchorMin): a smaller one is always diffed.
func WithAnchorMin(n int) Option { return func(a *Archive) { a.SetAnchorMin(n) } }

// SetAnchorMin changes WithAnchorMin's while the archive is in use, for packs begun after it.
func (a *Archive) SetAnchorMin(n int) { a.setPack(func(s *packSettings) { s.anchorMin = n }) }

// packSettings are what a pack decides by: read once as it starts, so that one pass, its
// estimates included, keeps to one policy.
type packSettings struct {
	chunkMin  int64   // WithDeltaChunks'
	deltaMin  int64   // WithDeltaMin's
	anchorCut float64 // WithAnchorCut's
	anchorMin int
}

func (a *Archive) packing() packSettings {
	a.packMu.Lock()
	defer a.packMu.Unlock()
	return a.packSet
}

func (a *Archive) setPack(set func(*packSettings)) {
	a.packMu.Lock()
	defer a.packMu.Unlock()
	set(&a.packSet)
}

// DeltaMemory is a Differ that can say about how many bytes, beyond base and target, Diff
// holds. Delta search budgets by it; without it, by a guess.
type DeltaMemory interface {
	EncodeMemory(base, target int64) int64
}

// ThreadedDiffer is a Differ that diffs on the threads it is given, and says what that holds:
// a chunked delta's chunks, diffed side by side, take one each.
type ThreadedDiffer interface {
	DiffThreads(base, target []byte, threads int) ([]byte, any, error)
	EncodeMemoryThreads(base, target int64, threads int) int64
}

// DeltaAllocator is a Differ that takes base and target in memory of its own, outside the
// Go heap, without copying them: delta search reads them straight into it. Diff may
// scramble memory it allocated.
type DeltaAllocator interface {
	Alloc(n int) (b []byte, free func())
}

// AloneSizer is a Differ that measures a target, n bytes read from r, compressed on its own
// without holding it, for what Diff(nil, target) would cost.
type AloneSizer interface {
	AloneSize(r io.Reader, n int64) (int64, error)
}

// DeltaOp is an op building its output from inputs [base, delta]. Chains of them are
// limited in depth, and a build budgeted by them.
type DeltaOp interface {
	// DecodeMemory is about what Build holds beyond its inputs' builds.
	DecodeMemory(base, target int64) int64
	// HoldsBase is whether Build holds the base whole, while it is built, for a base read as
	// stored (stored) or built.
	HoldsBase(stored bool) bool
}

func (a *Archive) encodeMemory(base, target int64) int64 {
	if m, ok := a.reg.Differ().(DeltaMemory); ok {
		return m.EncodeMemory(base, target)
	}
	return 2 * (base + target)
}

// deltaOp is op as a DeltaOp, if it is one.
func (a *Archive) deltaOp(op string) (DeltaOp, bool) {
	id, err := ParseOpID(op)
	if err != nil {
		return nil, false
	}
	o, ok := a.reg.Op(id)
	if !ok {
		return nil, false
	}
	d, ok := o.(DeltaOp)
	return d, ok
}

// Holder is an op whose builds hold more than they stream.
type Holder interface {
	// Holds is about how many bytes Build holds, inputs of these sizes being read or built.
	Holds(params json.RawMessage, inputs []int64) int64
}

// buildMemory is about what building n holds at its peak. Only deltas and Holders are counted: one
// that holds its base whole, built while it is read, holds every base in a chain of them.
// Other ops stream, or spool to the store's temporary files. Each node is counted once: every
// chunk of a chunked delta names its base, so a chain of them has chunks^depth paths.
func (a *Archive) buildMemory(n *node) int64 {
	return a.buildMemoryOf(n, map[*node]int64{}, func(n *node) []*node { return n.inputs })
}

// buildMemoryOf is buildMemory by the inputs inputsOf gives, nil for one not to count.
func (a *Archive) buildMemoryOf(n *node, known map[*node]int64, inputsOf func(*node) []*node) (m int64) {
	if n.recipe == nil {
		return 0
	}
	if m, ok := known[n]; ok {
		return m
	}
	known[n] = 0 // met again beneath itself, which only inputs chosen lazily can be
	defer func() { known[n] = m }()
	inputs := inputsOf(n)
	if d, ok := a.deltaOp(n.recipe.Op); ok && len(inputs) > 0 && inputs[0] != nil {
		b := inputs[0]
		if d.HoldsBase(b.blob || b.isHeld()) {
			return max(b.size+a.buildMemoryOf(b, known, inputsOf), d.DecodeMemory(b.size, n.size))
		}
		return a.buildMemoryOf(b, known, inputsOf) + d.DecodeMemory(b.size, n.size) // the base builds as it is read
	}
	for _, c := range inputs {
		if c != nil {
			m = max(m, a.buildMemoryOf(c, known, inputsOf))
		}
	}
	if h, ok := n.op.(Holder); ok {
		sizes := make([]int64, len(n.recipe.Inputs))
		for i, in := range n.recipe.Inputs {
			sizes[i] = in.Size()
		}
		m += h.Holds(n.recipe.Params, sizes)
	}
	return m
}

// searchMemory is about what searchDelta holds at its peak for a target of t bytes: the
// target, and the most of encoding against the largest base held whole (or building it),
// measuring the target alone beside the delta found, and building that delta to check it.
func (a *Archive) searchMemory(t int64, bases []*node) int64 {
	var b, build, held int64
	d, _ := a.reg.Op(a.reg.Differ().Op())
	dop, _ := d.(DeltaOp)
	for _, n := range bases {
		b, build = max(b, n.size), max(build, a.buildMemory(n))
		if dop != nil && dop.HoldsBase(n.blob || n.isHeld()) {
			held = max(held, n.size)
		}
	}
	var decode int64
	if dop != nil {
		decode = dop.DecodeMemory(b, t) + held
	}
	return t + max(b+max(build, a.encodeMemory(b, t)), t+a.encodeMemory(0, t), t+max(build, decode))
}

// PathKey normalizes a container path for finding the same file in another release. A
// directory with a digit in its name becomes "#", since that is where versions go
// ("ruby/4.0.7_1/" and "ruby/4.0.8/" match); in the file name only runs of digits do, so
// "libssl.so.3" stays distinct from "libcrypto.so.3".
func PathKey(path string) string {
	parts := strings.Split(strings.TrimPrefix(path, "./"), "/")
	for i, p := range parts[:len(parts)-1] {
		if strings.IndexFunc(p, unicode.IsDigit) >= 0 {
			parts[i] = "#"
		}
	}
	var b strings.Builder
	digits := false
	for _, r := range parts[len(parts)-1] {
		if unicode.IsDigit(r) {
			if !digits {
				b.WriteByte('#')
			}
			digits = true
			continue
		}
		digits = false
		b.WriteRune(r)
	}
	parts[len(parts)-1] = b.String()
	return strings.Join(parts, "/")
}

// deltaFound is a delta worth storing: the recipe building its target, those it builds from
// if chunked (chunkRecipes), in the order they can be stored, and the patches they read.
type deltaFound struct {
	rec     *Recipe
	parts   []*Recipe
	heads   []Hash // parts' targets' (ingest's head index)
	patches []heldPatch
	base    Hash
	had     []Hash        // read by it and had already through base (dropHad)
	size    int64         // the patches' bytes
	via     string        // what found base (Delta.Via)
	took    time.Duration // diffing
}

// tier is how far a search got through the screening cascade.
type tier int

const (
	tierNone     tier = iota // no candidate at all, or a base could not be built
	tierSized                // tier 0: no candidate within the size, ratio, chain and memory limits
	tierScreened             // tier 1: no candidate at the path, and none found by content similar enough
	tierAnchored             // tier 2: every candidate held too few of the target's anchors (WithAnchorCut)
	tierProbed               // tier 2: every candidate turned away by its anchors or probe diff, a probe at least
	tierEncoded              // tier 3: encoded in full; found is nil if no delta was worth storing
)

type searchResult struct {
	found *deltaFound
	// conclusive is false if a base could not be built, or found, so that another search might find
	// more.
	conclusive bool
	tier       tier
	dropped    int   // candidates found by content turned away at tier 1
	signed     int   // signatures computed
	weight     int64 // memory budgeted for the encode
}

// An object's stored signature is its minhash signatures, for finding objects like it, then
// its anchors (anchors.Encode), for how much of a target a base holds: both from the one read
// of its bytes pack's signing makes.

// signature returns h's stored minhash signatures, nil if none.
func (a *Archive) signature(h Hash) (*minhash.Sigs, error) {
	b, err := a.store.Signature(h)
	if err != nil || len(b) < 2*minhash.Size {
		return nil, err
	}
	s := new(minhash.Sigs)
	if s.UnmarshalBinary(b[:2*minhash.Size]) != nil {
		return nil, nil
	}
	return s, nil
}

// storedAnchors returns h's stored anchors, nil if none.
func (a *Archive) storedAnchors(h Hash) (anchors.Set, error) {
	_, keys, err := a.anchorPoints(h)
	if keys == nil {
		return nil, err
	}
	return anchors.SetOf(keys), nil
}

// anchorSample is the most anchor keys an object is indexed by (anchors.Sample): the index
// took a page write per 8 KiB of every large object signed, 20 GB for 1.5 TiB. On
// spike/baserecall a cap of 64 found every base the whole index did, 16 all but one.
const anchorSample = 256

// anchorQuery is the most of an object's anchor keys finding its bases looks up: a sample, as
// the index is, of more keys than it, for a base's that only it sampled.
const anchorQuery = 4 * anchorSample

// signCommit is how many objects pack signs between commits, at most anchorSample index rows
// each: a store's other writers, pin renewals among them, get in between.
var signCommit = 256

// putSignature records h's signature and indexes a sample of its anchors.
func (a *Archive) putSignature(h Hash, s *minhash.Sigs, offs []int, keys []uint64) error {
	b, err := s.MarshalBinary()
	if err != nil {
		return err
	}
	if err := a.indexAnchors(h, keys); err != nil {
		return err
	}
	return a.store.AddSignature(h, b, anchors.Encode(offs, keys), s.BandKeys())
}

func (a *Archive) indexAnchors(h Hash, keys []uint64) error {
	kept, scale := anchors.Sample(keys, anchorSample)
	return a.store.AddAnchors(h, kept, scale)
}

// signedWithAnchors is whether a signature, as Signed reports it, holds anchors: beside it,
// or after the minhashes in a row written before they were apart. One with neither, from
// before anchors were stored, is signed again.
func signedWithAnchors(size int, anchored bool) bool {
	return anchored || size > 2*minhash.Size
}

// splitSignatures moves the anchors of each signature written with them after its minhashes
// into their own place, so reading a signature reads no anchors: 2.4 GB over 44k signatures
// on one store, every pack. Nothing is read but the signatures.
func (pk *packer) splitSignatures(ctx context.Context) error {
	a := pk.a
	var todo []Hash
	if err := a.store.Signed(func(h Hash, size int, anchored bool) error {
		if !anchored && size > 2*minhash.Size {
			todo = append(todo, h)
		}
		return nil
	}); err != nil || len(todo) == 0 {
		return err
	}
	ctx, t := a.countTask(ctx, "split", "signatures", "objects", int64(len(todo)))
	defer t.End()
	start := time.Now()
	err := a.batch(func(a *Archive) error {
		cp, _ := a.store.(Checkpointer)
		for i, h := range todo {
			if err := ctx.Err(); err != nil {
				return err
			}
			b, err := a.store.Signature(h)
			if err != nil {
				return err
			}
			if len(b) > 2*minhash.Size {
				if err := a.store.AddSignature(h, b[:2*minhash.Size], b[2*minhash.Size:], nil); err != nil {
					return err
				}
			}
			t.Set(int64(i+1), 0)
			if cp != nil && i%signCommit == signCommit-1 {
				if err := cp.Checkpoint(); err != nil {
					return err
				}
			}
		}
		return nil
	})
	a.logf("pack: anchors split from %d signatures in %v", len(todo), time.Since(start).Round(time.Millisecond))
	return err
}

// anchorIndexNote holds the sampling the anchor index was built with: a store indexed
// otherwise, or before sampling, is indexed again from its signatures' keys.
const anchorIndexNote = "anchor-index"

func anchorIndexValue() string { return fmt.Sprintf("sample %d", anchorSample) }

// reindex indexes again, from their stored keys, the anchors of every signed object of objs,
// unless the index was built as putSignature builds it now: no blob is read.
func (pk *packer) reindex(ctx context.Context, objs []Hash) error {
	a := pk.a
	if vals, err := a.store.Note(anchorIndexNote); err != nil || slices.Contains(vals, anchorIndexValue()) {
		return err
	}
	start, n := time.Now(), 0
	ctx, t := a.countTask(ctx, "reindex", "anchors", "objects", int64(len(objs)))
	defer t.End()
	err := a.batch(func(a *Archive) error {
		cp, _ := a.store.(Checkpointer)
		for i, h := range objs {
			if err := ctx.Err(); err != nil {
				return err
			}
			if _, keys, err := a.anchorPoints(h); err != nil {
				return err
			} else if keys != nil {
				if err := a.indexAnchors(h, keys); err != nil {
					return err
				}
				n++
			}
			t.Set(int64(i+1), 0)
			if cp != nil && i%signCommit == signCommit-1 {
				if err := cp.Checkpoint(); err != nil {
					return err
				}
			}
		}
		vals, err := a.store.Note(anchorIndexNote)
		if err != nil {
			return err
		}
		for _, v := range vals {
			if err := a.store.DeleteNote(anchorIndexNote, v); err != nil {
				return err
			}
		}
		return a.store.AddNote(anchorIndexNote, []string{anchorIndexValue()})
	})
	a.logf("pack: anchor index rebuilt from %d signatures in %v", n, time.Since(start).Round(time.Millisecond))
	return err
}

// fits is whether a base of b bytes is worth trying for a target of t, by size alone.
func fits(b, t int64) bool {
	return b > 0 && b <= maxDeltaInput && b <= sizeRatio*t && t <= sizeRatio*b
}

// sliceWriter fills b.
type sliceWriter struct {
	b []byte
	n int
}

func (w *sliceWriter) Write(p []byte) (int, error) {
	if len(p) > len(w.b)-w.n {
		return 0, errors.New("reassemble: base built longer than planned")
	}
	w.n += copy(w.b[w.n:], p)
	return len(p), nil
}

// alloc is n bytes for a delta's input, in the differ's own memory if it has any.
func (a *Archive) alloc(n int64) ([]byte, func()) {
	if al, ok := a.reg.Differ().(DeltaAllocator); ok {
		return al.Alloc(int(n))
	}
	return make([]byte, n), func() {}
}

// searchDelta finds a delta of obj worth storing against peers (objects at its path,
// newest first) or found (objects found by content, most alike first), and checks it builds
// obj. It writes nothing but the signatures it computes. p plans the bases and the check:
// pack's plans as if obj's blob were gone.
//
// Candidates pass a cascade, cheapest first. Tier 0: size, ratio, chain depth and memory.
// Tier 1: a base found by content must score contentSimilar by signature; a peer at its
// path need only score above nothing, since files at one path proved related with little in
// common by signature, unless the target is incompressible. Sharing no window, a pair
// shares too little for a delta worth storing: map tiles (PREBUILT/6_30_20/UFI_NETWORK.db),
// one path key with their digits made #, were diffed against the other tiles of their
// release, 12-17 s each, to find nothing. A
// target from screenMin is then encoded against its most similar base only (a peer on a
// tie), a smaller one against all. Tier 2: a target from probeMin is probed (probe). Tier
// 3: the full diff, stored if under deltaWorth of the target alone. (A cheap stream diff at
// tier 2 turned related pairs away: see docs/plan.md.)
// via names the search that found each of found, and atPath tells objects at the target's
// path, for the log.
func (a *Archive) searchDelta(ctx context.Context, obj Object, peers, found []Hash, via map[Hash]string, atPath func(Hash) bool, p *planner, set packSettings) (r searchResult, err error) {
	differ := a.reg.Differ()
	d := obj.Digests()
	r.conclusive = true
	if differ == nil || d.Size == 0 || len(peers)+len(found) == 0 {
		return r, nil
	}
	if _, ok := a.reg.Op(differ.Op()); !ok {
		return searchResult{}, fmt.Errorf("reassemble: differ op %s is not registered", differ.Op())
	}
	type cand struct {
		n     *node
		peer  bool
		sim   float64 // -1: unknown
		share float64 // of the target's anchors the base holds; -1: unknown
	}
	var cands []cand
	seen := map[Hash]bool{d.ID: true}
	for i, hs := range [][]Hash{peers, found} {
		for _, c := range hs {
			if seen[c] {
				continue
			}
			seen[c] = true
			if a.deltaDepth(c) >= maxDeltaChain {
				continue
			}
			n, err := p.plan(c)
			if err != nil {
				a.logf("%s: delta base %s: %v", d.ID, c, err)
				r.conclusive = false
				continue
			}
			if !fits(n.size, d.Size) || a.searchMemory(d.Size, []*node{n}) > a.deltaBudget {
				continue
			}
			cands = append(cands, cand{n, i == 0, -1, -1})
		}
	}
	if len(cands) == 0 {
		if r.conclusive {
			r.tier = tierSized
		}
		return r, nil
	}

	var tsig *minhash.Sigs
	if d.Size >= screenMin {
		if tsig, err = a.signature(d.ID); err != nil {
			return searchResult{}, err
		}
	}
	if tsig != nil {
		err := func() error {
			_, st := a.countTask(ctx, "screen", "", "candidates", int64(len(cands)))
			defer st.End()
			tk, err := a.storedAnchors(d.ID)
			if err != nil {
				return err
			}
			for i := range cands {
				s, err := a.signature(cands[i].n.hash)
				if err != nil {
					return err
				}
				if s != nil {
					cands[i].sim = tsig.Similarity(s)
				}
				// Anchors see content minhash's windows miss: an edit every 30 bytes leaves none
				// of its 32- and 64-byte windows, and about half of the anchors' 16-byte spans
				// (spike/baserecall).
				if bk, err := a.storedAnchors(cands[i].n.hash); err != nil {
					return err
				} else if bk != nil && len(tk) >= set.anchorMin {
					shared, total := anchors.Shared(bk, tk)
					cands[i].share = float64(shared) / float64(total)
				}
				st.Add(1)
			}
			return nil
		}()
		if err != nil {
			return searchResult{}, err
		}
	}
	// score ranks candidates: the more of the target either measure says the base holds.
	score := func(c cand) float64 { return max(c.sim, c.share) }
	// A base at the target's path is encoded against whatever it scores, unless the target
	// is incompressible too: compressed or encrypted bytes alike enough to share anything
	// share whole windows. A 2 GB such pair took 141s to make no delta.
	noise := false
	if tsig != nil && slices.ContainsFunc(cands, func(c cand) bool { return c.peer && c.sim >= 0 && c.sim < contentSimilar }) {
		if noise, err = incompressibleTarget(obj, d.Size); err != nil {
			return searchResult{}, err
		}
	}
	best := -1.0
	anchoredOut := 0
	cands = slices.DeleteFunc(cands, func(c cand) bool {
		// One found by anchors is screened by them, not by minhash.
		if !strings.Contains(via[c.n.hash], "anchors") && (!c.peer || noise && c.sim >= 0 || c.sim == 0) && c.sim < contentSimilar {
			r.dropped++
			best = max(best, c.sim)
			return true
		}
		// The anchor cut, before building the base, where both sides' anchors are stored;
		// otherwise it applies once the base is built.
		if c.share >= 0 && c.share < set.anchorCut {
			anchoredOut++
			a.logf("%s %s: no delta: base %s (sim %.3f, anchors %.3f) holds under %.2f of its anchors, by its signature", d.ID, obj.Hint().Path, c.n.hash, c.sim, c.share, set.anchorCut)
			return true
		}
		return false
	})
	if len(cands) == 0 {
		if anchoredOut > 0 && r.dropped == 0 {
			r.tier = tierAnchored
			return r, nil
		}
		a.logf("%s %s: no delta: bases too dissimilar (at most %.3f)", d.ID, obj.Hint().Path, best)
		r.tier = tierScreened
		return r, nil
	}
	if d.Size >= screenMin {
		// Stable: of equals, the first peer, the newest.
		slices.SortStableFunc(cands, func(x, y cand) int {
			if sx, sy := score(x), score(y); sx != sy {
				return cmp.Compare(sy, sx)
			}
			if x.peer != y.peer {
				if x.peer {
					return -1
				}
				return 1
			}
			return 0
		})
		cands = cands[:1]
	}
	bases := make([]*node, len(cands))
	// sim says, in the log, what screening saw of a base: its similarity, and whether it is
	// at the target's path.
	sims := map[Hash]string{}
	for i, c := range cands {
		bases[i] = c.n
		sims[c.n.hash] = "sim ?"
		if c.sim >= 0 {
			sims[c.n.hash] = fmt.Sprintf("sim %.3f", c.sim)
		}
		if c.peer {
			sims[c.n.hash] += ", at its path"
			// Whether content search proposed it too, and which: the recall that would let
			// path pairing go (scripts/anchorstats reports it).
			if v := via[c.n.hash]; v != "" {
				sims[c.n.hash] += ", also by " + v
			}
		} else if v := via[c.n.hash]; v != "" {
			if atPath(c.n.hash) { // the path would have found it too
				sims[c.n.hash] += ", at its path, also by " + v
			} else {
				sims[c.n.hash] += ", by " + v
			}
		}
	}
	r.tier = tierEncoded
	chunked := len(bases) == 1 && a.chunkable(set, d, bases[0])
	// Read from trash, or built if that is purged meanwhile: whichever holds more.
	either := slices.Clone(bases)
	for _, n := range bases {
		either = append(either, a.bytesOf(ctx, n))
	}
	r.weight = min(a.searchMemory(d.Size, either), a.deltaBudget)
	if chunked {
		r.weight = min(a.chunkedMemory(d.Size, bases[0].size, max(a.buildMemory(either[0]), a.buildMemory(either[1]))), a.deltaBudget)
	}
	release, err := a.budget(ctx, r.weight)
	if err != nil {
		return searchResult{}, err
	}
	defer release()
	// Timed from the memory grant, so a wait for the budget does not count.
	start := time.Now()
	var diffTime, anchorTime time.Duration
	chunks := 0
	took := func() string {
		s := fmt.Sprintf("in %.1fs (diff %.1fs, anchors %.2fs, budget %d MiB", time.Since(start).Seconds(), diffTime.Seconds(), anchorTime.Seconds(), r.weight>>20)
		if chunks > 0 {
			s += fmt.Sprintf(", %d chunks", chunks)
		}
		return s + ")"
	}

	target, free := a.alloc(d.Size)
	freeTarget := sync.OnceFunc(free)
	defer freeTarget()
	read := func() error {
		_, rt := a.withTask(ctx, "read", d.ID.String(), d.Size)
		defer rt.End()
		for off := 0; off < len(target); {
			k := min(len(target)-off, 64<<20)
			if _, err := obj.ReadAt(target[off:off+k], int64(off)); err != nil && err != io.EOF {
				return err
			}
			off += k
			rt.Add(int64(k))
		}
		return nil
	}
	// buildBase builds n into base, a step of its own.
	buildBase := func(n *node, base []byte) error {
		bctx, bt := a.withTask(ctx, "read", n.hash.String(), n.size)
		defer bt.End()
		w := &sliceWriter{b: base}
		_, err := a.runPlanned(bctx, a.bytesOf(ctx, n), &taskWriter{w, bt})
		if err == nil && w.n != len(base) {
			err = fmt.Errorf("built %d bytes, want %d", w.n, len(base))
		}
		return err
	}
	if err := read(); err != nil {
		return searchResult{}, err
	}
	// Anchors shared with each base decide whether to diff it (WithAnchorCut), and are logged
	// beside what the diff made of it. Stored with the signature; anchored here otherwise.
	t := time.Now()
	tOffs, tKeys, err := a.anchorPoints(d.ID)
	if err != nil {
		return searchResult{}, err
	}
	if tKeys == nil || tsig == nil && d.Size >= screenMin {
		tOffs, tKeys = anchors.Points(target)
		if tsig == nil && d.Size >= screenMin {
			// Signed for later searches by content, as pack signs what it stores.
			s := minhash.Sum(target)
			r.signed++
			if err := a.putSignature(d.ID, &s, tOffs, tKeys); err != nil {
				return searchResult{}, err
			}
		}
	}
	tAnchors := anchors.SetOf(tKeys)
	anchorTime += time.Since(t)
	probedOut := 0
	var bestDelta struct {
		base   *node
		delta  []byte
		params any
	}
	var chunkedFound *deltaFound
	for i, n := range bases {
		if err := ctx.Err(); err != nil {
			return searchResult{}, err
		}
		if i > 0 {
			if err := read(); err != nil { // the last Diff may have scrambled it
				return searchResult{}, err
			}
		}
		base, freeBase := a.alloc(n.size)
		if err := buildBase(n, base); err != nil {
			freeBase()
			a.logf("%s: delta base %s: %v", d.ID, n.hash, err)
			r.conclusive = false
			continue
		}
		t := time.Now()
		bOffs, bKeys, err := a.anchorPoints(n.hash)
		if err != nil {
			freeBase()
			return searchResult{}, err
		}
		if bKeys == nil {
			bOffs, bKeys = anchors.Points(base)
		}
		shared, total := anchors.Shared(anchors.SetOf(bKeys), tAnchors)
		sims[n.hash] += fmt.Sprintf(", anchors %d/%d", shared, total)
		anchorTime += time.Since(t)
		if total >= set.anchorMin && float64(shared) < set.anchorCut*float64(total) {
			freeBase()
			anchoredOut++
			a.logf("%s %s: no delta: base %s (%s) holds under %.2f of its anchors %s", d.ID, obj.Hint().Path, n.hash, sims[n.hash], set.anchorCut, took())
			continue
		}
		if chunked {
			f, err := a.diffInChunks(ctx, differ, d, n, base, target, bOffs, bKeys, tOffs, tKeys, &diffTime, &anchorTime)
			freeBase()
			switch {
			case err != nil:
				a.logf("%s: chunked delta against %s: %v", d.ID, n.hash, err)
			case f.ratio > probeWorth:
				probedOut++
				a.logf("%s %s: no delta: probe against %s (%s) kept %.2f of its slices alone %s", d.ID, obj.Hint().Path, n.hash, sims[n.hash], f.ratio, took())
			default:
				chunkedFound, chunks = f.found, f.chunks
			}
			continue
		}
		t = time.Now()
		if d.Size >= a.probeMin {
			_, pt := a.withTask(ctx, "probe", n.hash.String(), n.size)
			worth, ratio, err := a.probe(differ, base, target)
			pt.End()
			diffTime += time.Since(t)
			if err != nil {
				freeBase()
				a.logf("%s: probe against %s: %v", d.ID, n.hash, err)
				continue
			}
			if !worth {
				freeBase()
				probedOut++
				a.logf("%s %s: no delta: probe against %s (%s) kept %.2f of its slices alone %s", d.ID, obj.Hint().Path, n.hash, sims[n.hash], ratio, took())
				continue
			}
			// Built again: the probe's diff may have scrambled it.
			if err := buildBase(n, base); err != nil {
				freeBase()
				a.logf("%s: delta base %s: %v", d.ID, n.hash, err)
				r.conclusive = false
				continue
			}
			t = time.Now()
		}
		_, dt := a.withTask(ctx, "diff", n.hash.String(), d.Size)
		if f, ok := ctx.Value(diffCostKey{}).(func(int64) time.Duration); ok {
			dt.Expect(f(d.Size + n.size)) // HDiffPatch's progress cannot be seen
		}
		delta, params, err := differ.Diff(base, target)
		dt.End()
		diffTime += time.Since(t)
		freeBase()
		if err != nil {
			a.logf("%s: delta against %s: %v", d.ID, n.hash, err)
			continue
		}
		if bestDelta.delta == nil || len(delta) < len(bestDelta.delta) {
			bestDelta.base, bestDelta.delta, bestDelta.params = n, delta, params
		}
	}
	if bestDelta.delta == nil && chunkedFound == nil {
		switch {
		case anchoredOut == len(bases):
			r.tier = tierAnchored
		case probedOut+anchoredOut == len(bases):
			r.tier = tierProbed
		}
		return r, nil
	}
	// Measured only now: most objects have no usable base, and this compresses the whole
	// object.
	var alone int64
	if as, ok := differ.(AloneSizer); ok {
		freeTarget()
		_, at := a.withTask(ctx, "alone", d.ID.String(), d.Size)
		alone, err = as.AloneSize(&taskReader{io.NewSectionReader(obj, 0, d.Size), at}, d.Size)
		at.End()
	} else if err = read(); err == nil {
		var b []byte
		b, _, err = differ.Diff(nil, target)
		alone = int64(len(b))
		freeTarget()
	}
	if err != nil {
		return searchResult{}, err
	}
	f := chunkedFound
	if f == nil {
		params, err := canonicalJSON(bestDelta.params)
		if err != nil {
			return searchResult{}, err
		}
		patch := heldPatch{a.id.Sum(bestDelta.delta), bestDelta.delta}
		f = &deltaFound{
			rec: &Recipe{
				Schema: SchemaVersion,
				Target: TargetOf(d),
				Op:     differ.Op().String(),
				Params: params,
				Inputs: []InputSpec{RefTo(bestDelta.base.hash, bestDelta.base.size), RefTo(patch.id, int64(len(patch.b)))},
				Meta:   &Meta{Analyzer: metaDelta, Tool: a.tool},
			},
			patches: []heldPatch{patch},
			base:    bestDelta.base.hash,
			size:    int64(len(patch.b)),
		}
	}
	if float64(f.size) > deltaWorth*float64(alone) {
		a.logf("%s %s: no delta: %d bytes against %s (%s), alone %d %s", d.ID, obj.Hint().Path, f.size, f.base, sims[f.base], alone, took())
		return r, nil
	}
	// Checked with the patches in memory, before anything is stored.
	if err := a.checkFound(ctx, p, f); err != nil {
		a.logf("%s: delta against %s does not rebuild it: %v", d.ID, f.base, err)
		r.conclusive = !errors.Is(err, ErrNotFound)
		return r, nil
	}
	a.logf("%s %s: delta of %d bytes against %s (%s; alone %d) %s", d.ID, obj.Hint().Path, f.size, f.base, sims[f.base], alone, took())
	r.found = f
	return r, nil
}

// diffCostKey carries what pack expects a whole diff of so many bytes of target and base to
// take, for its step's task.
type diffCostKey struct{}

// budget waits for n bytes of the delta memory budget, counting them towards its peak
// (PackReport.MemoryPeak) until release.
func (a *Archive) budget(ctx context.Context, n int64) (release func(), err error) {
	if err := a.deltaMem.acquire(ctx, n); err != nil {
		return nil, err
	}
	now := a.deltaHeld.Add(n)
	for peak := a.deltaPeak.Load(); now > peak && !a.deltaPeak.CompareAndSwap(peak, now); peak = a.deltaPeak.Load() {
	}
	return func() {
		a.deltaHeld.Add(-n)
		a.deltaMem.release(n)
	}, nil
}

// storeDelta stores f's patches and recipes.
func (a *Archive) storeDelta(ctx context.Context, f *deltaFound) error {
	em := &emitter{a: a, ctx: ctx}
	for _, p := range f.patches {
		ref, err := em.Raw(bytes.NewReader(p.b))
		if err != nil {
			return err
		}
		if ref.Ref.ID != p.id {
			return fmt.Errorf("reassemble: delta stored as %s, want %s", ref.Ref.ID, p.id)
		}
	}
	for i, r := range f.parts {
		// Made up, as a stream's corrections are: no aliases, unless it is a file already.
		fresh, err := a.missing([]Hash{r.Target.ID})
		if err != nil {
			return err
		}
		if _, err := a.putRecipe(r); err != nil {
			return err
		}
		if err := a.store.AddHead(f.heads[i], r.Target.Size, r.Target.ID); err != nil {
			return err
		}
		if len(fresh) > 0 {
			if err := a.markSynthetic(r.Target.ID); err != nil {
				return err
			}
		}
	}
	if _, err := a.putRecipe(f.rec); err != nil {
		return err
	}
	if a.observer == nil {
		return nil
	}
	a.observe(Delta{Target: f.rec.Target.ID, Base: f.base, Size: f.size, TargetSize: f.rec.Target.Size, Path: a.memberPath(f.rec.Target.ID),
		Op: f.rec.Op, Chunks: len(f.parts), Via: f.via, Took: f.took})
	return nil
}

// deltaDepth is how many deltas deep h is: 0 for anything not built by a DeltaOp, whole or
// in chunks.
func (a *Archive) deltaDepth(h Hash) int {
	for depth := 0; depth <= maxDeltaChain; depth++ {
		b, ok, err := a.deltaBase(h)
		if err != nil {
			return maxDeltaChain
		}
		if !ok {
			return depth
		}
		h = b
	}
	return maxDeltaChain
}

// deltaBase is the base h is a delta of, if it is one: a DeltaOp's first input, or for a
// chunked delta (chunkRecipes), the base its chunks' windows are of.
func (a *Archive) deltaBase(h Hash) (Hash, bool, error) {
	rs, err := a.store.Recipes(h)
	if err != nil {
		return Hash{}, false, err
	}
	for _, r := range rs {
		if len(r.Inputs) == 0 || r.Inputs[0].Ref == nil {
			continue
		}
		if r.Meta != nil && r.Meta.Analyzer == metaChunks {
			for _, in := range r.Inputs { // one had already may not tell (dropHad)
				if in.Ref == nil {
					continue
				}
				if b, ok, err := a.chunkBase(in.Ref.ID); ok || err != nil {
					return b, ok, err
				}
			}
			continue
		}
		if _, ok := a.deltaOp(r.Op); ok {
			return r.Inputs[0].Ref.ID, true, nil
		}
	}
	return Hash{}, false, nil
}

// chunkBase is the pair's base of a chunked delta's chunk c: c is a delta of a window, or a
// window itself, or a delta of the base whole.
func (a *Archive) chunkBase(c Hash) (Hash, bool, error) {
	windowOf := func(h Hash) (Hash, bool, error) {
		rs, err := a.store.Recipes(h)
		for _, r := range rs {
			if r.Meta != nil && r.Meta.Analyzer == metaWindow && len(r.Inputs) == 1 && r.Inputs[0].Ref != nil {
				return r.Inputs[0].Ref.ID, true, nil
			}
		}
		return Hash{}, false, err
	}
	if b, ok, err := windowOf(c); ok || err != nil {
		return b, ok, err
	}
	rs, err := a.store.Recipes(c)
	if err != nil {
		return Hash{}, false, err
	}
	for _, r := range rs {
		if _, ok := a.deltaOp(r.Op); ok && len(r.Inputs) > 0 && r.Inputs[0].Ref != nil {
			if b, ok, err := windowOf(r.Inputs[0].Ref.ID); ok || err != nil {
				return b, ok, err
			}
			return r.Inputs[0].Ref.ID, true, nil
		}
	}
	return Hash{}, false, nil
}

// hintKey is the path-index key for an object emitted with hint: its path's key, and its
// kind, so a deflate stream and the file it holds, at one path, are not tried as each
// other's bases.
func hintKey(hint Hint) string {
	k := PathKey(hint.Path)
	if hint.Kind != "" {
		k += "|" + hint.Kind
	}
	return k
}

// nameKey is hintKey keeping the file name's digits, marked by a leading "=": the parts of
// one file (VIT_NA.hafp00 to hafp09) share a hintKey, and were each other's bases and one
// serial chain in pack, while only part 3 of one release is part 3's base in the next.
func nameKey(hint Hint) string {
	dir, name := path.Split(strings.TrimPrefix(hint.Path, "./"))
	k := "=" + strings.TrimSuffix(PathKey(dir+"x"), "x") + name
	if hint.Kind != "" {
		k += "|" + hint.Kind
	}
	return k
}

// recordPath records that h was found at hint's path, with its kind after a "|": as it was
// found, for browsing; pack derives the keys it pairs releases by (hintKey, nameKey).
func (a *Archive) recordPath(hint Hint, h Hash) error {
	if hint.Path == "" {
		return nil
	}
	k := hint.Path
	if hint.Kind != "" {
		k += "|" + hint.Kind
	}
	return a.store.AddPath(k, h)
}

// pathHint is the hint recordPath recorded as key. A kind holds no "|"; a path may.
func pathHint(key string) Hint {
	if i := strings.LastIndexByte(key, '|'); i >= 0 {
		return Hint{Path: key[:i], Kind: key[i+1:]}
	}
	return Hint{Path: key}
}

// PackReport says what Pack changed, and how far its searches got through the cascade
// (searchDelta): of the blobs tried, Sized stopped at tier 0, Screened at tier 1, Anchored
// and Probed at tier 2, Encoded reached the full diff, and Deltas of those were stored.
type PackReport struct {
	Signed   int // objects signed by content, for finding bases
	Tried    int // blobs searched for a delta
	Skipped  int // blobs searched before, against the same bases
	Sized    int // blobs with no candidate within the size, ratio, chain and memory limits
	Dropped  int // candidates turned away by similarity: found by content, or peers of an incompressible blob
	Alone    int // blobs with no candidate base at all, recorded so, searched again once one appears
	Screened int // blobs with no candidate left after that: none at their path
	Anchored int // blobs whose every candidate held too few of their anchors (WithAnchorCut)
	Probed   int // blobs whose every candidate's probe diff, or anchors, showed no delta worth storing
	Encoded  int // blobs diffed in full against a base
	Deltas   int // blobs stored as deltas
	// Rechunked is whole deltas diffed again in chunks, now that chunks take them
	// (WithDeltaChunks), their whole patches left to gc.
	Rechunked int
	Trashed   int64 // bytes of the blobs deltas replaced, moved to trash
	Added     int64 // bytes of the deltas
	// MemoryPeak is the most memory searches were budgeted at once (WithDeltaMemory).
	MemoryPeak int64
	Elapsed    time.Duration
}

// triedDelta is the hint kind pack records searched blobs under, which no analyzer's is.
const triedDelta = "#delta"

// Pack makes deltas for stored blobs against other objects found at the same path, or with
// similar content, and deletes each blob a delta replaces once its object is checked to
// build without it. It goes oldest first, so of two releases stored whole the older becomes
// a delta of the newer: the newest, the likeliest read, stays cheapest.
//
// Blobs are first signed by content (once: signatures are stored), and found by it through
// a band index. A blob is packed only after the older blobs at its paths, and those it or
// they found by content; the rest run in parallel, up to the archive's concurrency and delta
// memory. Searches write nothing but signatures; each delta found is stored in a batch of
// its own, one at a time. A blob searched in vain is recorded with its bases, and not
// searched again until they change. Compact skips it by compactVersions too: raise its when a
// change here could find more.
func (a *Archive) Pack(ctx context.Context) (PackReport, error) {
	defer a.writing()()
	defer a.trimCopies()
	start := time.Now()
	pk := &packer{a: a, set: a.packing(), age: map[Hash]int{}, keys: map[Hash][]string{}, byKey: map[string][]Hash{}, similar: map[Hash][]Hash{}, via: map[Hash]map[Hash]string{}}
	if a.reg.Differ() == nil {
		return pk.rep, nil
	}
	a.deltaPeak.Store(a.deltaHeld.Load())
	err := pk.run(ctx)
	pk.mu.Lock()
	pk.rep.MemoryPeak = a.deltaPeak.Load()
	defer pk.mu.Unlock()
	if ferr := a.batch(pk.flush); err == nil {
		err = ferr
	}
	pk.rep.Elapsed = time.Since(start)
	return pk.rep, err
}

type packer struct {
	a   *Archive
	set packSettings
	// mu serializes commits, so each checks what the last stored, and guards the rest.
	mu    sync.Mutex
	rep   PackReport
	tally *packTally  // shown as it goes
	tried []triedBlob // searched in vain, not yet recorded

	// Read before any search, and only read during them.
	age     map[Hash]int // order first recorded at a path
	keys    map[Hash][]string
	byKey   map[string][]Hash // each by age
	similar map[Hash][]Hash   // found by content: by band keys, then by anchors, best first
	// via names the search that found each of similar's: "bands", "anchors", or both,
	// logged with each pair to measure them against each other and against the path.
	via map[Hash]map[Hash]string
}

func (pk *packer) run(ctx context.Context) error {
	a := pk.a
	var objs []Hash // by age
	type keyed struct {
		k string
		h Hash
	}
	seen := map[keyed]bool{}
	if err := a.store.PathRows(func(key string, h Hash) error {
		if _, ok := pk.age[h]; !ok {
			pk.age[h] = len(objs)
			objs = append(objs, h)
		}
		hint := pathHint(key)
		for _, k := range []string{nameKey(hint), hintKey(hint)} {
			// Two paths of one object may share a key: it is there once.
			if !seen[keyed{k, h}] {
				seen[keyed{k, h}] = true
				pk.keys[h] = append(pk.keys[h], k)
				pk.byKey[k] = append(pk.byKey[k], h)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, hs := range pk.byKey { // a key can get an older object, first seen at another key, after a newer
		slices.SortFunc(hs, func(x, y Hash) int { return pk.age[x] - pk.age[y] })
	}
	sizes := map[Hash]int64{}
	if err := a.store.Blobs(func(h Hash, size int64) error {
		if _, ok := pk.age[h]; ok && size > 0 && size >= pk.set.deltaMin && size <= maxDeltaInput {
			sizes[h] = size
		}
		return nil
	}); err != nil {
		return err
	}
	var blobs []Hash // what may become deltas, by age
	for _, h := range objs {
		if _, ok := sizes[h]; !ok {
			continue
		}
		if rs, err := a.store.Recipes(h); err != nil || len(rs) > 0 {
			if err != nil {
				return err
			}
			continue
		}
		blobs = append(blobs, h)
	}
	if err := pk.splitSignatures(ctx); err != nil {
		return err
	}
	if err := pk.reindex(ctx, objs); err != nil {
		return err
	}
	if err := pk.sign(ctx, blobs, sizes); err != nil {
		return err
	}
	if err := pk.findBases(ctx, blobs, sizes); err != nil {
		return err
	}
	if err := pk.schedule(ctx, blobs, sizes); err != nil {
		return err
	}
	return pk.rechunk(ctx)
}

// findBases finds by content each signed blob's candidate bases, by minhash bands and by
// the anchor index, up to deltaCandidates each: a few queries a blob, WithConcurrency at once.
func (pk *packer) findBases(ctx context.Context, blobs []Hash, sizes map[Hash]int64) error {
	var todo []Hash
	for _, h := range blobs {
		if sizes[h] >= screenMin {
			todo = append(todo, h)
		}
	}
	if len(todo) == 0 {
		return nil
	}
	// A query a blob, of a sample of its anchors: its size does not weigh.
	prog := newCountProgress(pk.a, "finding bases", todo)
	defer prog.stop()
	type bases struct {
		found []Hash
		via   map[Hash]string
	}
	out := make([]bases, len(todo))
	g, gctx := errgroup.WithContext(ctx)
	// Queries, each a read: more at once than the store serves only queue, 40 jobs for 9.
	jobs := pk.a.jobs
	if r, ok := pk.a.store.(Readers); ok {
		jobs = min(jobs, max(r.Readers(), 1))
	}
	g.SetLimit(jobs)
	for i, h := range todo {
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				return err
			}
			prog.begin(h)
			defer prog.end(h)
			var err error
			out[i].found, out[i].via, err = pk.basesOf(h)
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}
	for i, h := range todo {
		pk.similar[h], pk.via[h] = out[i].found, out[i].via
	}
	return nil
}

// basesOf is findBases for one blob: the objects found, best first, and which search found
// each, "bands", "anchors" or both.
func (pk *packer) basesOf(h Hash) ([]Hash, map[Hash]string, error) {
	a := pk.a
	s, err := a.signature(h)
	if err != nil || s == nil {
		return nil, nil, err
	}
	byBands, err := a.store.Similar(s.BandKeys(), deltaCandidates+1)
	if err != nil {
		return nil, nil, err
	}
	var byAnchors []Hash
	if _, keys, err := a.anchorPoints(h); err != nil {
		return nil, nil, err
	} else if keys != nil {
		// A sample, as the index holds: every key of a 2 GB object made its query 14 s.
		keys, scale := anchors.Sample(keys, anchorQuery)
		if byAnchors, err = a.store.AnchorHolders(keys, scale, anchorCommon, deltaCandidates+1); err != nil {
			return nil, nil, err
		}
	}
	self := func(x Hash) bool { return x == h }
	byBands, byAnchors = slices.DeleteFunc(byBands, self), slices.DeleteFunc(byAnchors, self)
	via := map[Hash]string{}
	var found []Hash
	for _, src := range []struct {
		name string
		hs   []Hash
	}{{"bands", byBands}, {"anchors", byAnchors}} {
		for _, x := range src.hs[:min(len(src.hs), deltaCandidates)] {
			if via[x] == "" {
				found = append(found, x)
				via[x] = src.name
			} else {
				via[x] += " and " + src.name
			}
		}
	}
	return found, via, nil
}

// sign stores a signature for each of blobs large enough to be screened that has none,
// reading them in parallel.
func (pk *packer) sign(ctx context.Context, blobs []Hash, sizes map[Hash]int64) error {
	a := pk.a
	done := map[Hash]bool{}
	if err := a.store.Signed(func(h Hash, size int, anchored bool) error {
		done[h] = signedWithAnchors(size, anchored)
		return nil
	}); err != nil {
		return err
	}
	var todo []Hash
	for _, h := range blobs {
		if sizes[h] >= screenMin && !done[h] {
			todo = append(todo, h)
		}
	}
	type signed struct {
		h    Hash
		sig  minhash.Sigs
		offs []int
		keys []uint64
	}
	var prog *progress
	if len(todo) > 0 {
		prog = newProgress(a, "signing", todo, sizes)
		defer prog.stop()
	}
	g, gctx := errgroup.WithContext(ctx)
	in, out := make(chan Hash), make(chan signed)
	g.Go(func() error {
		defer close(in)
		for _, h := range todo {
			select {
			case in <- h:
			case <-gctx.Done():
				return gctx.Err()
			}
		}
		return nil
	})
	var workers sync.WaitGroup
	for range cap(a.slots) + 1 {
		workers.Add(1)
		g.Go(func() error {
			defer workers.Done()
			for h := range in {
				bl, err := a.store.OpenBlob(h)
				if errors.Is(err, ErrNotFound) { // no longer a blob
					continue
				}
				if err != nil {
					return err
				}
				prog.begin(h)
				m, as := minhash.New(), new(anchors.Stream)
				_, err = io.Copy(io.MultiWriter(m, as), bl)
				bl.Close()
				prog.end(h)
				if err != nil {
					return err
				}
				offs, keys := as.Finish()
				select {
				case out <- signed{h, m.Sum(), offs, keys}:
				case <-gctx.Done():
					return gctx.Err()
				}
			}
			return nil
		})
	}
	go func() { workers.Wait(); close(out) }()
	g.Go(func() error {
		return a.batch(func(a *Archive) error {
			cp, _ := a.store.(Checkpointer)
			held := 0 // objects signed since the last commit
			commit := func() error {
				if held = 0; cp == nil {
					return nil
				}
				return cp.Checkpoint()
			}
			for {
				var s signed
				var ok bool
				select {
				case s, ok = <-out:
				default:
					// None ready: commit rather than hold the write lock while blobs are read.
					if err := commit(); err != nil {
						return err
					}
					s, ok = <-out
				}
				if !ok {
					return gctx.Err()
				}
				if err := a.putSignature(s.h, &s.sig, s.offs, s.keys); err != nil {
					return err
				}
				if err := gctx.Err(); err != nil {
					return err
				}
				if held++; held >= signCommit {
					if err := commit(); err != nil {
						return err
					}
				}
				pk.rep.Signed++
			}
		})
	})
	return g.Wait()
}

// pathKeys are h's name keys if another object shares one, else its path keys (nameKey).
func (pk *packer) pathKeys(h Hash) []string {
	var named, paths []string
	shared := false
	for _, k := range pk.keys[h] {
		if !strings.HasPrefix(k, "=") {
			paths = append(paths, k)
			continue
		}
		named = append(named, k)
		shared = shared || len(pk.byKey[k]) > 1
	}
	if shared {
		return named
	}
	return paths
}

// peers are the other objects at h's paths, newest first. Few are wanted of what may be tens
// of thousands at a key, so they are merged as asked for.
func (pk *packer) peers(h Hash) iter.Seq[Hash] {
	return func(yield func(Hash) bool) {
		var left [][]Hash
		for _, k := range pk.pathKeys(h) {
			left = append(left, pk.byKey[k])
		}
		for {
			newest := -1
			for _, hs := range left {
				if len(hs) > 0 {
					newest = max(newest, pk.age[hs[len(hs)-1]])
				}
			}
			if newest < 0 {
				return
			}
			var x Hash
			for i, hs := range left { // it may be at several keys
				if len(hs) > 0 && pk.age[hs[len(hs)-1]] == newest {
					x, left[i] = hs[len(hs)-1], hs[:len(hs)-1]
				}
			}
			if x != h && !yield(x) {
				return
			}
		}
	}
}

// atPathOf reports whether an object is among h's peers.
func (pk *packer) atPathOf(h Hash) func(Hash) bool {
	keys := pk.pathKeys(h)
	return func(x Hash) bool {
		return x != h && slices.ContainsFunc(pk.keys[x], func(k string) bool { return slices.Contains(keys, k) })
	}
}

// plan orders blobs and estimates what each will cost. next has, for each, those that wait
// for it, and waits how many each waits for.
func (pk *packer) plan(ctx context.Context, blobs []Hash, sizes map[Hash]int64) (next [][]int, waits []int, est *packEstimator, err error) {
	prog := newCountProgress(pk.a, "planning", blobs)
	defer prog.stop()
	idx := make(map[Hash]int, len(blobs))
	for i, h := range blobs {
		idx[h] = i
	}
	next, waits = make([][]int, len(blobs)), make([]int, len(blobs))
	edge := func(x, y Hash) {
		i, ok1 := idx[x]
		j, ok2 := idx[y]
		if !ok1 || !ok2 || i == j {
			return
		}
		if i > j {
			i, j = j, i
		}
		next[i] = append(next[i], j)
		waits[j]++
	}
	// Blobs at one path that may become each other's bases run oldest first: at once, each
	// could become the other's delta, and neither would build. Only one below screenMin has
	// bases by path, so it waits for all older there and all newer wait for it, and the
	// larger between two such run in any order. What waits for one waits through it for all
	// before: an edge a pair would be millions at a key.
	for k, hs := range pk.byKey {
		var last *Hash // the newest below screenMin
		var since []Hash
		for _, h := range hs {
			if _, ok := idx[h]; !ok || !slices.Contains(pk.pathKeys(h), k) {
				continue
			}
			if last != nil {
				edge(*last, h)
			}
			if sizes[h] >= screenMin {
				since = append(since, h)
				continue
			}
			for _, x := range since {
				edge(x, h)
			}
			last, since = &h, nil
		}
	}
	for h, found := range pk.similar {
		for _, x := range found {
			edge(h, x)
		}
	}

	class, diffBytes, bases := make([]packClass, len(blobs)), make([]int64, len(blobs)), make([][]Hash, len(blobs))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(pk.a.jobs) // past what the store reads at once: gathering peers takes a core
	for i, h := range blobs {
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				return err
			}
			prog.begin(h)
			defer prog.end(h)
			class[i], diffBytes[i], bases[i] = pk.predict(h, sizes[h])
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, nil, nil, err
	}
	settle(blobs, class, diffBytes, bases)
	return next, waits, newPackEstimator(cap(pk.a.slots)+1, class, diffBytes, next), nil
}

// schedule packs blobs, each once every older blob it may be a base of or have as one is
// done: those at its paths, and those it or they found by content. The edges all run from
// older to newer, so the order has no cycle.
func (pk *packer) schedule(ctx context.Context, blobs []Hash, sizes map[Hash]int64) error {
	if len(blobs) == 0 {
		return nil
	}
	next, waits, est, err := pk.plan(ctx, blobs, sizes)
	if err != nil {
		return err
	}
	order := make([]Hash, 0, len(blobs)) // shown as it should go, so that what is done is together
	for _, i := range est.order(waits) {
		order = append(order, blobs[i])
	}
	prog := newProgress(pk.a, "packing", order, sizes)
	pk.tally = newPackTally(order, sizes, prog.chunks)
	prog.task.packed.Store(pk.tally)
	defer prog.stop()
	prog.estimateBy(est.estimate)
	ctx = context.WithValue(ctx, taskKey{}, prog.task) // blobs' tasks under the pack's

	var mu sync.Mutex
	cond := sync.NewCond(&mu)
	left := len(blobs)
	ready := &readyQueue{chain: est.chains()}
	for i, w := range waits {
		if w == 0 {
			heap.Push(ready, i)
		}
	}
	g, gctx := errgroup.WithContext(ctx)
	stop := context.AfterFunc(gctx, func() { mu.Lock(); cond.Broadcast(); mu.Unlock() })
	defer stop()
	take := func() (int, bool) {
		mu.Lock()
		defer mu.Unlock()
		for ready.Len() == 0 && left > 0 && gctx.Err() == nil {
			cond.Wait()
		}
		if ready.Len() == 0 || gctx.Err() != nil {
			return 0, false
		}
		return heap.Pop(ready).(int), true
	}
	for range est.workers {
		g.Go(func() error {
			for {
				i, ok := take()
				if !ok {
					return gctx.Err()
				}
				prog.begin(blobs[i])
				bctx, bt := pk.a.withTask(context.WithValue(prog.under(gctx, blobs[i]), diffCostKey{}, est.wholeDiff), "pack", blobs[i].String(), sizes[blobs[i]])
				est.begin(i, bt) // a whole diff's progress cannot be seen
				err := pk.blob(bctx, blobs[i])
				bt.End()
				if exp, took := est.end(i); est.class[i].diffs() && sizes[blobs[i]] >= reportDiff {
					pk.a.logf("pack: %s, %d bytes (%d diffed): took %s, expected %s", blobs[i], sizes[blobs[i]], est.bytes[i], took.Round(time.Second), exp.Round(time.Second))
				}
				prog.end(blobs[i])
				if err != nil {
					return err
				}
				mu.Lock()
				for _, j := range next[i] {
					if waits[j]--; waits[j] == 0 {
						heap.Push(ready, j)
					}
				}
				left--
				cond.Broadcast()
				mu.Unlock()
			}
		})
	}
	return g.Wait()
}

type triedBlob struct {
	h   Hash
	key string
}

// blob packs h.
func (pk *packer) blob(ctx context.Context, h Hash) error {
	a := pk.a
	size, err := a.store.BlobSize(h)
	if err != nil || size == 0 || size > maxDeltaInput {
		return nil // not a blob: already a recipe
	}
	if rs, err := a.store.Recipes(h); err != nil || len(rs) > 0 {
		return nil
	}
	p := a.planner()
	p.without = &h
	// Content search finds bases for what it can see (signed objects: screenMin and more);
	// the path, only for what it cannot. The path's candidates are still noted, to log
	// whether it would have found the base content search chose.
	_, ct := a.countTask(ctx, "choosing bases", "", "candidates", 0)
	var peers []Hash
	if size < screenMin {
		peers = a.packCandidates(p, h, pk.peers(h), deltaCandidates, ct)
	}
	similar := a.packCandidates(p, h, slices.Values(pk.similar[h]), len(pk.similar[h]), ct)
	ct.End()
	cands := slices.Concat(peers, similar)
	slices.SortFunc(cands, func(x, y Hash) int { return bytes.Compare(x[:], y[:]) })
	cands = slices.Compact(cands)
	key := deltaKey(a.reg.Differ().Op(), cands)
	tried, err := a.store.Tried(h, triedDelta)
	if err != nil {
		return err
	}
	if len(cands) == 0 {
		// Recorded all the same, under the empty set's key, so a store can tell a blob pack
		// has looked at from one it has not (Stats.Unpacked); a base arriving later changes
		// the key, and it is searched then.
		pk.tally.settle(h, PackAlone, Hash{}, 0)
		if slices.Contains(tried, key) {
			return nil
		}
		pk.mu.Lock()
		pk.rep.Alone++
		pk.mu.Unlock()
		return pk.addTried(h, key)
	}
	done := slices.Contains(tried, key)
	pk.mu.Lock()
	if done {
		pk.rep.Skipped++
	} else {
		pk.rep.Tried++
	}
	pk.mu.Unlock()
	if done {
		pk.tally.settle(h, PackTried, Hash{}, 0)
		return nil
	}
	bl, err := a.store.OpenBlob(h)
	if errors.Is(err, ErrNotFound) { // no longer a blob
		return nil
	}
	if err != nil {
		return err
	}
	start := time.Now()
	r, err := a.searchDelta(ctx, &blobObject{bl, Digests{ID: h, Size: size}, Hint{}}, peers, similar, pk.via[h], pk.atPathOf(h), p, pk.set)
	bl.Close()
	if err == nil && r.found == nil {
		err = ctx.Err() // cut short, it may have found nothing for that
	}
	if r.found != nil {
		r.found.via, r.found.took = pk.via[h][r.found.base], time.Since(start)
	}
	pk.mu.Lock()
	pk.rep.Signed += r.signed
	pk.rep.Dropped += r.dropped
	switch r.tier {
	case tierSized:
		pk.rep.Sized++
	case tierScreened:
		pk.rep.Screened++
	case tierAnchored:
		pk.rep.Anchored++
	case tierProbed:
		pk.rep.Probed++
	case tierEncoded:
		pk.rep.Encoded++
	}
	pk.mu.Unlock()
	switch {
	case err != nil:
		return err
	case r.found != nil:
		return pk.commit(ctx, h, size, r.found)
	}
	pk.tally.settle(h, PackWhole, Hash{}, 0)
	if r.conclusive {
		return pk.addTried(h, key)
	}
	return nil
}

// packCandidates are up to n of hs, in order, that h may be a delta of: not too deep, and
// not needing h's blob, since a base that needs it could never let it go, and would only add
// a cycle. p plans without h's blob; its plans are reused by the search.
func (a *Archive) packCandidates(p *planner, h Hash, hs iter.Seq[Hash], n int, t *Task) []Hash {
	var out []Hash
	for x := range hs {
		if len(out) == n {
			break
		}
		if x == h {
			continue
		}
		t.Add(1)
		if n, err := p.plan(x); err != nil || n.size > maxDeltaInput || a.deltaDepth(x) >= maxDeltaChain {
			continue
		}
		out = append(out, x)
	}
	return out
}

// deltaKey names a search's bases, by the differ that searched: the same blob searched
// against the same bytes finds the same.
func deltaKey(op OpID, cands []Hash) string {
	sorted := slices.Clone(cands)
	slices.SortFunc(sorted, func(x, y Hash) int { return bytes.Compare(x[:], y[:]) })
	h := sha256.New()
	for _, c := range sorted {
		h.Write(c[:])
	}
	return op.String() + " " + hex.EncodeToString(h.Sum(nil)[:16])
}

// standsApart checks that what f takes as stored, its base and what is had through it, builds
// without h, f's target: then h builds through f whatever other bytes or recipe of its own is
// deleted. In the batch that deletes them, it takes the write lock first, so that no other
// batch changes the answer meanwhile.
func (a *Archive) standsApart(h Hash, f *deltaFound) error {
	if err := a.store.DropPins(a.now()); err != nil {
		return err
	}
	c := &buildCheck{barred: setOf(h)}
	for _, x := range append([]Hash{f.base}, f.had...) {
		if ok, err := c.builds(a, x); err != nil {
			return err
		} else if !ok {
			return &UnbuildableError{x, []string{"not without " + h.String()}}
		}
	}
	return nil
}

// commit stores f and deletes h's blob, in one batch. Searches run concurrently, so it
// checks that f's base still builds without h (standsApart): a commit since the search may have
// deleted a blob its plan used, and the plan now found may need h. The search built h
// through f with the plan it checked then; every recipe a plan uses was checked when it
// was stored.
func (pk *packer) commit(ctx context.Context, h Hash, size int64, f *deltaFound) error {
	a := pk.a
	_, st := a.withTask(ctx, "store", h.String(), f.size)
	defer st.End()
	pk.mu.Lock()
	defer pk.mu.Unlock()
	stored := false
	err := a.batch(func(a *Archive) error {
		stored = false
		if err := pk.flush(a); err != nil {
			return err
		}
		if err := a.standsApart(h, f); err != nil {
			a.logf("%s: keeping the blob: %v", h, err)
			return nil
		}
		if err := a.storeDelta(ctx, f); err != nil {
			return err
		}
		if !a.keepBlobs {
			if err := a.store.TrashBlob(h, ReasonPacked); err != nil {
				return err
			}
		}
		stored = true
		return nil
	})
	if err != nil {
		return err
	}
	if !stored {
		pk.tally.settle(h, PackWhole, Hash{}, 0)
		return nil
	}
	pk.tally.settle(h, PackDelta, f.base, f.size)
	st.Set(f.size, 0)
	pk.rep.Deltas++
	pk.rep.Added += f.size
	if !a.keepBlobs {
		pk.rep.Trashed += size
	}
	return nil
}

// addTried records that h has no delta against the bases key names, a batch at a time.
func (pk *packer) addTried(h Hash, key string) error {
	pk.mu.Lock()
	defer pk.mu.Unlock()
	pk.tried = append(pk.tried, triedBlob{h, key})
	if len(pk.tried) < 1024 {
		return nil
	}
	return pk.a.batch(pk.flush)
}

// flush records pk.tried; mu is held.
func (pk *packer) flush(a *Archive) error {
	for _, t := range pk.tried {
		if err := a.store.AddTried(t.h, triedDelta, []string{t.key}); err != nil {
			return err
		}
	}
	pk.tried = nil
	return nil
}

func mb(n int64) string { return fmt.Sprintf("%.1f MB", float64(n)/1e6) }

var sampleEncoder = sync.OnceValue(func() *zstd.Encoder {
	e, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
	if err != nil {
		panic(err)
	}
	return e
})

// incompressibleTarget reports whether 16 samples of 64 KiB spread over obj keep more than
// incompressible of their size at zstd's fastest level.
func incompressibleTarget(obj io.ReaderAt, size int64) (bool, error) {
	const samples, sample = 16, 64 << 10
	buf := make([]byte, sample)
	var raw, packed int
	for i := range int64(samples) {
		n, err := obj.ReadAt(buf, max(size-sample, 0)*i/(samples-1))
		if err != nil && err != io.EOF {
			return false, err
		}
		raw += n
		packed += len(sampleEncoder().EncodeAll(buf[:n], nil))
	}
	return float64(packed) > incompressible*float64(raw), nil
}

const (
	// probeSlices is how many slices of a target probe diffs.
	probeSlices = 4
	// probeWorth is the most a probe's delta may keep of its slices alone for the full diff
	// to run. Probes run a little over the full diff: of twelve pairs, at slices of 1/16 to
	// 1/64 of the target, related ones' rose by up to 0.11 (to 0.65 at most), unrelated ones
	// stayed at 1.00 or more, as the 2 GB pair's did (1.003, in 17s against 160s).
	probeWorth = 0.75
)

// probe diffs probeSlices slices of target, an eighth of probeMin each and spread over it,
// against base, and reports whether the full diff may be worth running (probeWorth), and
// what fraction of the slices compressed alone their delta is. Most of a large diff is the search for matches,
// which grows with the target: a 2 GB target unlike its base took 300s to make a delta
// larger than itself compressed. The probe searches about a sixteenth of that. It may
// scramble base (Differ.Diff); target it only reads.
func (a *Archive) probe(differ Differ, base, target []byte) (worth bool, ratio float64, err error) {
	slice := min(a.probeMin/8, int64(len(target))/probeSlices)
	sample := make([]byte, 0, probeSlices*slice)
	for i := range int64(probeSlices) {
		off := (int64(len(target)) - slice) * i / (probeSlices - 1)
		sample = append(sample, target[off:off+slice]...)
	}
	delta, _, err := differ.Diff(base, sample)
	if err != nil {
		return false, 0, err
	}
	alone, err := a.aloneSize(differ, sample)
	if err != nil {
		return false, 0, err
	}
	ratio = float64(len(delta)) / float64(max(alone, 1))
	return ratio <= probeWorth, ratio, nil
}
