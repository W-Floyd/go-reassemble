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

	"github.com/W-Floyd/go-reassemble/internal/chunks"
)

const (
	// maxDeltaChain is how many deltas deep a base may already be, as git caps pack deltas.
	maxDeltaChain = 8
	// maxDeltaInput bounds base and target, which a delta holds in memory together.
	maxDeltaInput = 256 << 20
	// deltaCandidates is how many of the most recent same-path objects are tried as bases.
	deltaCandidates = 3
	// deltaWorth is how small a delta must be against the target compressed on its own.
	deltaWorth = 0.5
	// screenMin is the size from which a target is screened by chunks before any encode;
	// a smaller one is cheap to encode, and too few chunks to judge by.
	screenMin = 1 << 20
	// screenShared is how much of a target a base must share by chunks to be encoded
	// against. Near zero: scattered edits spoil most chunks of a file that still deltas
	// well (a 16 MB map file shared under 30% and made a delta an eighth its size); what
	// shares nothing (other maps, ciphertext) is skipped.
	screenShared = 0.02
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
	f, _, err := a.searchDelta(ctx, obj, candidates, a.planner())
	if err != nil || f == nil {
		return false, err
	}
	return true, a.storeDelta(ctx, f)
}

// deltaFound is a delta worth storing, and the recipe building its target from it.
type deltaFound struct {
	rec   *Recipe
	delta []byte
}

// searchDelta finds the smallest delta of obj against candidates, if it is small enough to
// be worth storing, and checks it builds obj. It writes nothing. p plans the bases and the
// check: pack's plans as if obj's blob were gone. conclusive is false if a base could not
// be built, so that another search might find more.
func (a *Archive) searchDelta(ctx context.Context, obj Object, candidates []Hash, p *planner) (f *deltaFound, conclusive bool, err error) {
	differ := a.reg.Differ()
	d := named(obj) // every digest only once a delta is worth storing: most objects have none
	if differ == nil || d.Size == 0 || d.Size > maxDeltaInput || len(candidates) == 0 {
		return nil, true, nil
	}
	if _, ok := a.reg.Op(differ.Op()); !ok {
		return nil, false, fmt.Errorf("reassemble: differ op %s is not registered", differ.Op())
	}
	conclusive = true
	var bases []*node
	for _, c := range candidates {
		if c == d.SHA256 || a.deltaDepth(c) >= maxDeltaChain {
			continue
		}
		n, err := p.plan(c)
		if err != nil {
			a.logf("%s: delta base %s: %v", d.SHA256, c, err)
			conclusive = false
			continue
		}
		if n.size <= maxDeltaInput {
			bases = append(bases, n)
		}
	}
	if len(bases) == 0 {
		return nil, conclusive, nil
	}
	weight := min(a.searchMemory(d.Size, bases), a.deltaBudget)
	if err := a.deltaMem.Acquire(ctx, weight); err != nil {
		return nil, false, err
	}
	defer a.deltaMem.Release(weight)

	target := make([]byte, d.Size)
	if _, err := obj.ReadAt(target, 0); err != nil && err != io.EOF {
		return nil, false, err
	}
	// A large target is encoded against its most similar base only, and none if no base
	// shares enough of it: encoding is what costs, and most same-path objects share little.
	// Bases are measured as they are built; only the one chosen is built again, to hold.
	if d.Size >= screenMin {
		chunked := chunks.Split(target)
		var most *node
		var mostShared int64
		for _, n := range bases {
			if err := ctx.Err(); err != nil {
				return nil, false, err
			}
			set := chunks.NewSet()
			if _, err := a.run(ctx, n, set); err != nil {
				a.logf("%s: delta base %s: %v", d.SHA256, n.hash, err)
				conclusive = false
				continue
			}
			if shared := chunked.In(set); shared > mostShared {
				most, mostShared = n, shared
			}
		}
		if most == nil || float64(mostShared) < screenShared*float64(d.Size) {
			a.logf("%s %s: no delta: bases share at most %.1f%% of it", d.SHA256, obj.Hint().Path, 100*float64(mostShared)/float64(d.Size))
			return nil, conclusive, nil
		}
		bases = []*node{most}
	}
	var best struct {
		base   *node
		delta  []byte
		params any
	}
	for _, n := range bases {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		var base bytes.Buffer
		base.Grow(int(n.size))
		if _, err := a.run(ctx, n, &base); err != nil {
			a.logf("%s: delta base %s: %v", d.SHA256, n.hash, err)
			conclusive = false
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
		return nil, conclusive, nil
	}
	// Measured only now: most objects have no usable base, and this compresses the whole
	// object.
	alone, _, err := differ.Diff(nil, target)
	if err != nil {
		return nil, false, err
	}
	if float64(len(best.delta)) > deltaWorth*float64(len(alone)) {
		a.logf("%s %s: no delta: %d bytes against %s, alone %d", d.SHA256, obj.Hint().Path, len(best.delta), best.base.hash, len(alone))
		return nil, conclusive, nil
	}
	if o, ok := obj.(*blobObject); ok && o.d.SHA1 == (SHA1{}) {
		dg := NewDigester()
		dg.Write(target)
		d = dg.Sum()
	} else if d, err = fullDigests(obj); err != nil {
		return nil, false, err
	}
	params, err := json.Marshal(best.params)
	if err != nil {
		return nil, false, err
	}
	if params, err = Canonical(params); err != nil {
		return nil, false, err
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
		return nil, conclusive, nil
	}
	a.logf("%s %s: delta of %d bytes against %s (alone %d)", d.SHA256, obj.Hint().Path, len(best.delta), best.base.hash, len(alone))
	return &deltaFound{rec, best.delta}, conclusive, nil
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
	Tried   int   // blobs searched for a delta
	Skipped int   // blobs searched before, against the same bases
	Deltas  int   // blobs stored as deltas
	Freed   int64 // bytes of the blobs deltas replaced
	Added   int64 // bytes of the deltas
	Elapsed time.Duration
}

// triedDelta is the hint kind pack records searched blobs under, which no analyzer's is.
const triedDelta = "#delta"

// Pack makes deltas for stored blobs against other objects found at the same path, and
// deletes each blob a delta replaces once its object is checked to build without it. It
// goes oldest first, so of two releases stored whole the older becomes a delta of the
// newer: the newest, the likeliest read, stays cheapest.
//
// Path groups are packed in parallel, up to the archive's concurrency and delta memory,
// each in order. Searches write nothing; each delta found is stored in a batch of its own,
// one at a time. A blob searched in vain is recorded with its bases, and not searched
// again until they change.
func (a *Archive) Pack(ctx context.Context) (PackReport, error) {
	start := time.Now()
	pk := &packer{a: a}
	if a.reg.Differ() == nil {
		return pk.rep, nil
	}
	var groups [][]Hash
	if err := a.store.PathGroups(func(hs []Hash) error {
		if len(hs) > 1 {
			groups = append(groups, hs)
		}
		return nil
	}); err != nil {
		return pk.rep, err
	}
	g, gctx := errgroup.WithContext(ctx)
	ch := make(chan []Hash)
	g.Go(func() error {
		defer close(ch)
		for _, hs := range groups {
			select {
			case ch <- hs:
			case <-gctx.Done():
				return gctx.Err()
			}
		}
		return nil
	})
	for range cap(a.slots) + 1 {
		g.Go(func() error {
			for hs := range ch {
				if err := pk.group(gctx, hs); err != nil {
					return err
				}
			}
			return nil
		})
	}
	err := g.Wait()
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
	// busy are the blobs being packed: the same bytes at several paths are in several
	// groups, and are searched one group at a time, so that once one stores a delta the
	// rest see it.
	busy map[Hash]chan struct{}
}

// claim waits until no other group is packing h, and then claims it until release.
func (pk *packer) claim(h Hash) {
	for {
		pk.mu.Lock()
		ch, ok := pk.busy[h]
		if !ok {
			if pk.busy == nil {
				pk.busy = map[Hash]chan struct{}{}
			}
			pk.busy[h] = make(chan struct{})
			pk.mu.Unlock()
			return
		}
		pk.mu.Unlock()
		<-ch
	}
}

func (pk *packer) release(h Hash) {
	pk.mu.Lock()
	defer pk.mu.Unlock()
	close(pk.busy[h])
	delete(pk.busy, h)
}

type triedBlob struct {
	h   Hash
	key string
}

// group packs hs's blobs in order.
func (pk *packer) group(ctx context.Context, hs []Hash) error {
	for _, h := range hs {
		if err := ctx.Err(); err != nil {
			return err
		}
		pk.claim(h)
		err := pk.blob(ctx, h, hs)
		pk.release(h)
		if err != nil {
			return err
		}
	}
	return nil
}

// blob packs h, of group hs.
func (pk *packer) blob(ctx context.Context, h Hash, hs []Hash) error {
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
	cands := a.packCandidates(p, h, hs)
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
	f, conclusive, err := a.searchDelta(ctx, &blobObject{bl, Digests{SHA256: h, Size: size}, Hint{}}, cands, p)
	bl.Close()
	switch {
	case err != nil:
		return err
	case f != nil:
		return pk.commit(ctx, h, size, f)
	case conclusive:
		return pk.addTried(h, key)
	}
	return nil
}

// packCandidates are the newest of hs that h may be a delta of: not too deep, and not
// needing h's blob, since a base that needs it could never let it go, and would only add a
// cycle. p plans without h's blob; its plans are reused by the search.
func (a *Archive) packCandidates(p *planner, h Hash, hs []Hash) []Hash {
	var out []Hash
	for i := len(hs) - 1; i >= 0 && len(out) < deltaCandidates; i-- {
		x := hs[i]
		if x == h {
			continue
		}
		if n, err := p.plan(x); err != nil || n.size > maxDeltaInput || a.deltaDepth(x) >= maxDeltaChain {
			continue
		}
		out = append(out, x)
	}
	slices.Reverse(out)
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
