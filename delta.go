package reassemble

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"

	"github.com/W-Floyd/go-reassemble/internal/minhash"
)

const (
	// maxDeltaChain is how many deltas deep a base may already be, as git caps pack deltas.
	maxDeltaChain = 8
	// maxDeltaInput bounds base and target, which a delta holds in memory together.
	maxDeltaInput = 256 << 20
	// deltaCandidates is how many of the most recent same-path objects are tried as bases,
	// and how many found by content.
	deltaCandidates = 3
	// deltaWorth is how small a delta must be against the target compressed on its own.
	deltaWorth = 0.5
	// screenMin is the size from which a target is screened by similarity before any encode,
	// and an object signed and indexed by content: a smaller one is cheap to encode, and has
	// too few features (one per 256 bytes) to judge by.
	screenMin = 64 << 10
	// screenSimilar is the least estimated similarity of a base to encode a target against.
	// A delta is worth storing from about 0.28 (half shared); 0.1 is about a fifth shared,
	// whose delta is 0.8 of the target alone, and real pairs that made no delta scored 0.06 at
	// most (spike/simhash).
	screenSimilar = 0.1
)

// WithDeltaMemory bounds the memory delta searches hold at once, across concurrent ingests
// and pack's workers (default 4 GiB). A search needing more than the whole budget runs
// alone. It bounds live memory: the heap grows past that by GOGC's margin.
func WithDeltaMemory(n int64) Option {
	return func(a *Archive) { a.deltaBudget, a.deltaMem = n, semaphore.NewWeighted(n) }
}

// WithDeltas turns delta search at ingest on or off (off by default): Pack makes deltas
// for what is stored, when there is time.
func WithDeltas(on bool) Option { return func(a *Archive) { a.deltas = on } }

// DeltaMemory is a Differ that can say about how many bytes, beyond base and target, Diff
// holds (EncodeMemory) and building its delta holds (DecodeMemory). Delta search budgets by
// it; without it, by a guess.
type DeltaMemory interface {
	EncodeMemory(base, target int64) int64
	DecodeMemory(base, target int64) int64
}

func (a *Archive) encodeMemory(base, target int64) int64 {
	if m, ok := a.reg.Differ().(DeltaMemory); ok {
		return m.EncodeMemory(base, target)
	}
	return 2 * (base + target)
}

func (a *Archive) decodeMemory(base, target int64) int64 {
	if m, ok := a.reg.Differ().(DeltaMemory); ok {
		return m.DecodeMemory(base, target)
	}
	return base + target
}

// buildMemory is about what building n holds at its peak. Only deltas are counted: one
// holds its base whole, built while it is read, so a chain holds every base in it. Other
// ops stream, or spool to the store's temporary files.
func (a *Archive) buildMemory(n *node) int64 {
	if n.recipe == nil {
		return 0
	}
	if n.recipe.Op == a.reg.Differ().Op().String() && len(n.inputs) > 0 && n.inputs[0] != nil {
		b := n.inputs[0]
		return max(b.size+a.buildMemory(b), a.decodeMemory(b.size, n.size))
	}
	var m int64
	for _, c := range n.inputs {
		if c != nil {
			m = max(m, a.buildMemory(c))
		}
	}
	return m
}

// searchMemory is about what searchDelta holds at its peak for a target of t bytes: the
// target, and the most of encoding against the largest base held whole (or building it),
// encoding the target alone beside the delta found, and building that delta to check it.
// Screening streams bases, holding only what building one holds.
func (a *Archive) searchMemory(t int64, bases []*node) int64 {
	var b, build int64
	for _, n := range bases {
		b, build = max(b, n.size), max(build, a.buildMemory(n))
	}
	return t + max(b+max(build, a.encodeMemory(b, t)), t+a.encodeMemory(0, t), t+max(b+build, a.decodeMemory(b, t)))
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

// tryDelta stores a recipe building obj as a delta against one of candidates, if one makes
// a delta small enough to be worth it. It reports whether it did.
func (a *Archive) tryDelta(ctx context.Context, obj Object, candidates []Hash) (bool, error) {
	r, err := a.searchDelta(ctx, obj, candidates, a.planner())
	if err != nil || r.found == nil {
		return false, err
	}
	return true, a.storeDelta(ctx, r.found)
}

// deltaFound is a delta worth storing, and the recipe building its target from it.
type deltaFound struct {
	rec   *Recipe
	delta []byte
}

type searchResult struct {
	found *deltaFound
	// conclusive is false if a base could not be built, so that another search might find
	// more.
	conclusive bool
	screened   bool // every base was too dissimilar to encode against
	signed     int  // signatures computed
}

// signature returns h's stored signature, nil if none.
func (a *Archive) signature(h Hash) (*minhash.Sig, error) {
	b, err := a.store.Signature(h)
	if err != nil || b == nil {
		return nil, err
	}
	s := new(minhash.Sig)
	return s, s.UnmarshalBinary(b)
}

func (a *Archive) putSignature(h Hash, s *minhash.Sig) error {
	b, err := s.MarshalBinary()
	if err != nil {
		return err
	}
	return a.store.AddSignature(h, b, s.BandKeys())
}

// screen picks the base most similar to the target, and none if even it is too dissimilar.
func screen(target *minhash.Sig, bases []*node, sigs map[Hash]*minhash.Sig) (best *node, sim float64) {
	sim = -1
	for _, n := range bases {
		if s := target.Similarity(sigs[n.hash]); s > sim {
			best, sim = n, s
		}
	}
	return best, sim
}

// searchDelta finds the smallest delta of obj against candidates, if it is small enough to
// be worth storing, and checks it builds obj. It writes nothing but the signatures it
// computes. p plans the bases and the check: pack's plans as if obj's blob were gone.
func (a *Archive) searchDelta(ctx context.Context, obj Object, candidates []Hash, p *planner) (r searchResult, err error) {
	differ := a.reg.Differ()
	d := named(obj) // every digest only once a delta is worth storing: most objects have none
	r.conclusive = true
	if differ == nil || d.Size == 0 || d.Size > maxDeltaInput || len(candidates) == 0 {
		return r, nil
	}
	if _, ok := a.reg.Op(differ.Op()); !ok {
		return searchResult{}, fmt.Errorf("reassemble: differ op %s is not registered", differ.Op())
	}
	var bases []*node
	for _, c := range candidates {
		if c == d.SHA256 || a.deltaDepth(c) >= maxDeltaChain {
			continue
		}
		n, err := p.plan(c)
		if err != nil {
			a.logf("%s: delta base %s: %v", d.SHA256, c, err)
			r.conclusive = false
			continue
		}
		if n.size <= maxDeltaInput {
			bases = append(bases, n)
		}
	}
	if len(bases) == 0 {
		return r, nil
	}
	// A large target is encoded against its most similar base only, and none if no base is
	// similar enough: encoding is what costs, and most candidates share little. With every
	// signature stored, as pack's usually are, that is decided before reading anything.
	screened := func(sim float64) searchResult {
		a.logf("%s %s: no delta: bases too dissimilar (at most %.2f)", d.SHA256, obj.Hint().Path, sim)
		r.screened = true
		return r
	}
	var tsig *minhash.Sig
	sigs := map[Hash]*minhash.Sig{}
	ranked := d.Size < screenMin
	if !ranked {
		if tsig, err = a.signature(d.SHA256); err != nil {
			return searchResult{}, err
		}
		for _, n := range bases {
			s, err := a.signature(n.hash)
			if err != nil {
				return searchResult{}, err
			}
			if s != nil {
				sigs[n.hash] = s
			}
		}
		if tsig != nil && !tsig.Empty() && len(sigs) == len(bases) {
			best, sim := screen(tsig, bases, sigs)
			if sim < screenSimilar {
				return screened(sim), nil
			}
			bases, ranked = []*node{best}, true
		}
	}
	weight := min(a.searchMemory(d.Size, bases), a.deltaBudget)
	if err := a.deltaMem.Acquire(ctx, weight); err != nil {
		return searchResult{}, err
	}
	defer a.deltaMem.Release(weight)

	target := make([]byte, d.Size)
	if _, err := obj.ReadAt(target, 0); err != nil && err != io.EOF {
		return searchResult{}, err
	}
	if !ranked {
		if tsig == nil {
			s := minhash.Sum(target)
			tsig = &s
			r.signed++
			if err := a.putSignature(d.SHA256, tsig); err != nil {
				return searchResult{}, err
			}
		}
		if !tsig.Empty() {
			// Bases are signed as they are built; only the one chosen is built again, to hold.
			var signed []*node
			for _, n := range bases {
				if err := ctx.Err(); err != nil {
					return searchResult{}, err
				}
				if sigs[n.hash] == nil {
					h := minhash.New()
					if _, err := a.run(ctx, n, h); err != nil {
						a.logf("%s: delta base %s: %v", d.SHA256, n.hash, err)
						r.conclusive = false
						continue
					}
					s := h.Sum()
					sigs[n.hash] = &s
					r.signed++
					if err := a.putSignature(n.hash, &s); err != nil {
						return searchResult{}, err
					}
				}
				signed = append(signed, n)
			}
			best, sim := screen(tsig, signed, sigs)
			if best == nil {
				return r, nil
			}
			if sim < screenSimilar {
				return screened(sim), nil
			}
			bases = []*node{best}
		}
	}
	var best struct {
		base   *node
		delta  []byte
		params any
	}
	for _, n := range bases {
		if err := ctx.Err(); err != nil {
			return searchResult{}, err
		}
		var base bytes.Buffer
		base.Grow(int(n.size))
		if _, err := a.run(ctx, n, &base); err != nil {
			a.logf("%s: delta base %s: %v", d.SHA256, n.hash, err)
			r.conclusive = false
			continue
		}
		delta, params, err := differ.Diff(base.Bytes(), target)
		if err != nil {
			a.logf("%s: delta against %s: %v", d.SHA256, n.hash, err)
			continue
		}
		if best.delta == nil || len(delta) < len(best.delta) {
			best.base, best.delta, best.params = n, delta, params
		}
	}
	if best.delta == nil {
		return r, nil
	}
	// Measured only now: most objects have no usable base, and this compresses the whole
	// object.
	alone, _, err := differ.Diff(nil, target)
	if err != nil {
		return searchResult{}, err
	}
	if float64(len(best.delta)) > deltaWorth*float64(len(alone)) {
		a.logf("%s %s: no delta: %d bytes against %s, alone %d", d.SHA256, obj.Hint().Path, len(best.delta), best.base.hash, len(alone))
		return r, nil
	}
	if o, ok := obj.(*blobObject); ok && o.d.SHA1 == (SHA1{}) {
		dg := NewDigester()
		dg.Write(target)
		d = dg.Sum()
	} else if d, err = fullDigests(obj); err != nil {
		return searchResult{}, err
	}
	params, err := json.Marshal(best.params)
	if err != nil {
		return searchResult{}, err
	}
	if params, err = Canonical(params); err != nil {
		return searchResult{}, err
	}
	deltaRef := RefTo(sha256.Sum256(best.delta), int64(len(best.delta)))
	rec := &Recipe{
		Schema: SchemaVersion,
		Target: TargetOf(d),
		Op:     differ.Op().String(),
		Params: params,
		Inputs: []InputSpec{RefTo(best.base.hash, best.base.size), deltaRef},
		Meta:   &Meta{Analyzer: "delta", Tool: a.tool},
	}
	// Checked with the delta in memory, before anything is stored.
	held := &node{hash: deltaRef.Ref.SHA256, size: deltaRef.Ref.Size, held: io.NewSectionReader(bytes.NewReader(best.delta), 0, deltaRef.Ref.Size)}
	prev, had := p.memo[held.hash]
	p.memo[held.hash] = held
	n, err := p.planRecipe(rec)
	if err == nil {
		_, err = a.run(ctx, n, io.Discard)
	}
	if had {
		p.memo[held.hash] = prev
	} else {
		delete(p.memo, held.hash)
	}
	if err != nil {
		a.logf("%s: delta against %s does not rebuild it: %v", d.SHA256, best.base.hash, err)
		return r, nil
	}
	a.logf("%s %s: delta of %d bytes against %s (alone %d)", d.SHA256, obj.Hint().Path, len(best.delta), best.base.hash, len(alone))
	r.found = &deltaFound{rec, best.delta}
	return r, nil
}

// storeDelta stores f's delta and recipe.
func (a *Archive) storeDelta(ctx context.Context, f *deltaFound) error {
	em := &emitter{a: a, ctx: ctx}
	ref, err := em.Raw(bytes.NewReader(f.delta))
	if err != nil {
		return err
	}
	if *ref.Ref != *f.rec.Inputs[1].Ref {
		return fmt.Errorf("reassemble: delta stored as %s, want %s", ref.Ref.SHA256, f.rec.Inputs[1].Ref.SHA256)
	}
	_, err = a.store.PutRecipe(f.rec)
	return err
}

// deltaDepth is how many deltas deep h is: 0 for anything not built by the differ's op.
func (a *Archive) deltaDepth(h Hash) int {
	op := a.reg.Differ().Op().String()
	for depth := 0; depth <= maxDeltaChain; depth++ {
		rs, err := a.store.Recipes(h)
		if err != nil {
			return maxDeltaChain
		}
		i := slices.IndexFunc(rs, func(r *Recipe) bool { return r.Op == op && len(r.Inputs) > 0 && r.Inputs[0].Ref != nil })
		if i < 0 {
			return depth
		}
		h = rs[i].Inputs[0].Ref.SHA256
	}
	return maxDeltaChain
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

// recordPath files h under hint's key, for later delta searches.
func (a *Archive) recordPath(hint Hint, h Hash) error {
	if hint.Path == "" {
		return nil
	}
	return a.store.AddPath(hintKey(hint), h)
}

// PackReport says what Pack changed.
type PackReport struct {
	Signed   int   // objects signed by content, for finding bases
	Tried    int   // blobs searched for a delta
	Skipped  int   // blobs searched before, against the same bases
	Screened int   // blobs whose bases were all too dissimilar to encode against
	Deltas   int   // blobs stored as deltas
	Freed    int64 // bytes of the blobs deltas replaced
	Added    int64 // bytes of the deltas
	Elapsed  time.Duration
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
// searched again until they change.
func (a *Archive) Pack(ctx context.Context) (PackReport, error) {
	start := time.Now()
	pk := &packer{a: a, age: map[Hash]int{}, keys: map[Hash][]string{}, byKey: map[string][]Hash{}, similar: map[Hash][]Hash{}}
	if a.reg.Differ() == nil {
		return pk.rep, nil
	}
	err := pk.run(ctx)
	pk.mu.Lock()
	defer pk.mu.Unlock()
	if ferr := a.batch(pk.flush); err == nil {
		err = ferr
	}
	pk.rep.Elapsed = time.Since(start)
	return pk.rep, err
}

type packer struct {
	a *Archive
	// mu serializes commits, so each checks what the last stored, and guards the rest.
	mu    sync.Mutex
	rep   PackReport
	tried []triedBlob // searched in vain, not yet recorded

	// Read before any search, and only read during them.
	age     map[Hash]int // order first recorded at a path
	keys    map[Hash][]string
	byKey   map[string][]Hash
	similar map[Hash][]Hash // found by content, most band keys shared first
}

func (pk *packer) run(ctx context.Context) error {
	a := pk.a
	var objs []Hash // by age
	if err := a.store.PathRows(func(key string, h Hash) error {
		if _, ok := pk.age[h]; !ok {
			pk.age[h] = len(objs)
			objs = append(objs, h)
		}
		pk.keys[h] = append(pk.keys[h], key)
		pk.byKey[key] = append(pk.byKey[key], h)
		return nil
	}); err != nil {
		return err
	}
	sizes := map[Hash]int64{}
	if err := a.store.Blobs(func(h Hash, size int64) error {
		if _, ok := pk.age[h]; ok && size > 0 && size <= maxDeltaInput {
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
	if err := pk.sign(ctx, blobs, sizes); err != nil {
		return err
	}
	for _, h := range blobs {
		if sizes[h] < screenMin {
			continue
		}
		s, err := a.signature(h)
		if err != nil || s == nil {
			return err
		}
		found, err := a.store.Similar(s.BandKeys(), deltaCandidates+1)
		if err != nil {
			return err
		}
		found = slices.DeleteFunc(found, func(x Hash) bool { return x == h })
		pk.similar[h] = found[:min(len(found), deltaCandidates)]
	}
	return pk.schedule(ctx, blobs)
}

// sign stores a signature for each of blobs large enough to be screened that has none,
// reading them in parallel.
func (pk *packer) sign(ctx context.Context, blobs []Hash, sizes map[Hash]int64) error {
	a := pk.a
	var todo []Hash
	for _, h := range blobs {
		if sizes[h] < screenMin {
			continue
		}
		if b, err := a.store.Signature(h); err != nil {
			return err
		} else if b == nil {
			todo = append(todo, h)
		}
	}
	type signed struct {
		h   Hash
		sig minhash.Sig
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
				if err != nil {
					return err
				}
				m := minhash.New()
				_, err = io.Copy(m, bl)
				bl.Close()
				if err != nil {
					return err
				}
				select {
				case out <- signed{h, m.Sum()}:
				case <-gctx.Done():
					return gctx.Err()
				}
			}
			return nil
		})
	}
	go func() { workers.Wait(); close(out) }()
	g.Go(func() error {
		var batch []signed
		put := func() error {
			err := a.batch(func() error {
				for _, s := range batch {
					if err := a.putSignature(s.h, &s.sig); err != nil {
						return err
					}
				}
				return nil
			})
			pk.rep.Signed += len(batch)
			batch = batch[:0]
			return err
		}
		for s := range out {
			if batch = append(batch, s); len(batch) == 256 {
				if err := put(); err != nil {
					return err
				}
			}
		}
		return put()
	})
	return g.Wait()
}

// peers are the other objects at h's paths, newest first.
func (pk *packer) peers(h Hash) []Hash {
	var out []Hash
	for _, k := range pk.keys[h] {
		out = append(out, pk.byKey[k]...)
	}
	slices.SortFunc(out, func(x, y Hash) int { return pk.age[y] - pk.age[x] })
	out = slices.Compact(out)
	return slices.DeleteFunc(out, func(x Hash) bool { return x == h })
}

// schedule packs blobs, each once every older blob it may be a base of or have as one is
// done: those at its paths, and those it or they found by content. The edges all run from
// older to newer, so the order has no cycle.
func (pk *packer) schedule(ctx context.Context, blobs []Hash) error {
	if len(blobs) == 0 {
		return nil
	}
	idx := make(map[Hash]int, len(blobs))
	for i, h := range blobs {
		idx[h] = i
	}
	next := make([][]int, len(blobs))
	waits := make([]int, len(blobs))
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
	for _, hs := range pk.byKey {
		var prev *Hash
		for _, h := range slices.SortedFunc(slices.Values(hs), func(x, y Hash) int { return pk.age[x] - pk.age[y] }) {
			if _, ok := idx[h]; !ok {
				continue
			}
			if prev != nil {
				edge(*prev, h)
			}
			prev = &h
		}
	}
	for h, found := range pk.similar {
		for _, x := range found {
			edge(h, x)
		}
	}

	var mu sync.Mutex
	left := len(blobs)
	ready := make(chan int, len(blobs))
	for i, w := range waits {
		if w == 0 {
			ready <- i
		}
	}
	g, gctx := errgroup.WithContext(ctx)
	for range cap(pk.a.slots) + 1 {
		g.Go(func() error {
			for {
				var i int
				var ok bool
				select {
				case i, ok = <-ready:
				case <-gctx.Done():
					return gctx.Err()
				}
				if !ok {
					return nil
				}
				if err := pk.blob(gctx, blobs[i]); err != nil {
					return err
				}
				mu.Lock()
				for _, j := range next[i] {
					if waits[j]--; waits[j] == 0 {
						ready <- j
					}
				}
				if left--; left == 0 {
					close(ready)
				}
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
	cands := slices.Concat(a.packCandidates(p, h, pk.peers(h), deltaCandidates), a.packCandidates(p, h, pk.similar[h], len(pk.similar[h])))
	slices.SortFunc(cands, func(x, y Hash) int { return bytes.Compare(x[:], y[:]) })
	cands = slices.Compact(cands)
	if len(cands) == 0 {
		return nil
	}
	key := deltaKey(a.reg.Differ().Op(), cands)
	tried, err := a.store.Tried(h, triedDelta)
	if err != nil {
		return err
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
		return nil
	}
	bl, err := a.store.OpenBlob(h)
	if err != nil {
		return err
	}
	r, err := a.searchDelta(ctx, &blobObject{bl, Digests{SHA256: h, Size: size}, Hint{}}, cands, p)
	bl.Close()
	pk.mu.Lock()
	pk.rep.Signed += r.signed
	if r.screened {
		pk.rep.Screened++
	}
	pk.mu.Unlock()
	switch {
	case err != nil:
		return err
	case r.found != nil:
		return pk.commit(ctx, h, size, r.found)
	case r.conclusive:
		return pk.addTried(h, key)
	}
	return nil
}

// packCandidates are up to n of hs, in order, that h may be a delta of: not too deep, and
// not needing h's blob, since a base that needs it could never let it go, and would only add
// a cycle. p plans without h's blob; its plans are reused by the search.
func (a *Archive) packCandidates(p *planner, h Hash, hs []Hash, n int) []Hash {
	var out []Hash
	for _, x := range hs {
		if len(out) == n {
			break
		}
		if x == h {
			continue
		}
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

// commit stores f and deletes h's blob, in one batch. Searches run concurrently, so it
// checks that f's base still builds without h's blob: a commit since the search may have
// deleted a blob its plan used, and the plan now found may need h. The search built h
// through f with the plan it checked then; every recipe a plan uses was checked when it
// was stored.
func (pk *packer) commit(ctx context.Context, h Hash, size int64, f *deltaFound) error {
	a := pk.a
	pk.mu.Lock()
	defer pk.mu.Unlock()
	stored := false
	err := a.batch(func() error {
		stored = false
		if err := pk.flush(); err != nil {
			return err
		}
		p := a.planner()
		p.without = &h
		if _, err := p.plan(f.rec.Inputs[0].Ref.SHA256); err != nil {
			a.logf("%s: keeping the blob: %v", h, err)
			return nil
		}
		if err := a.storeDelta(ctx, f); err != nil {
			return err
		}
		if !a.keepBlobs {
			if err := a.store.DeleteBlob(h); err != nil {
				return err
			}
		}
		stored = true
		return nil
	})
	if err != nil || !stored {
		return err
	}
	pk.rep.Deltas++
	pk.rep.Added += int64(len(f.delta))
	if !a.keepBlobs {
		pk.rep.Freed += size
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
func (pk *packer) flush() error {
	for _, t := range pk.tried {
		if err := pk.a.store.AddTried(t.h, triedDelta, []string{t.key}); err != nil {
			return err
		}
	}
	pk.tried = nil
	return nil
}
