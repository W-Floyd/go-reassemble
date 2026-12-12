package reassemble

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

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

// deltaMemory is about what a delta of a target against a base holds at its peak: both,
// the next base being built, and the encoder's window over base and target.
func deltaMemory(target, base int64) int64 { return 2*target + 3*base }

// WithDeltaMemory bounds the memory delta search holds at once, across concurrent ingests
// (default 4 GiB). A search needing more than the whole budget runs alone.
func WithDeltaMemory(n int64) Option {
	return func(a *Archive) { a.deltaBudget, a.deltaMem = n, semaphore.NewWeighted(n) }
}

// WithDeltas turns delta search at ingest off or on (on by default, when the registry has
// a Differ).
func WithDeltas(on bool) Option { return func(a *Archive) { a.noDeltas = !on } }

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

// tryDelta stores a recipe building obj as a delta against an object found under the same
// path key, if one makes a delta small enough to be worth it. It reports whether it did.
func (a *Archive) tryDelta(ctx context.Context, obj Object, candidates []Hash) (bool, error) {
	differ := a.reg.Differ()
	d := named(obj) // every digest only once a delta is worth storing: most objects have none
	if differ == nil || d.Size == 0 || d.Size > maxDeltaInput || len(candidates) == 0 {
		return false, nil
	}
	if _, ok := a.reg.Op(differ.Op()); !ok {
		return false, fmt.Errorf("reassemble: differ op %s is not registered", differ.Op())
	}
	sizes := map[Hash]int64{}
	var largest int64
	for _, c := range candidates {
		if c == d.SHA256 || a.deltaDepth(c) >= maxDeltaChain {
			continue
		}
		if size, err := a.Size(c); err == nil && size <= maxDeltaInput {
			sizes[c] = size
			largest = max(largest, size)
		}
	}
	if len(sizes) == 0 {
		return false, nil
	}
	weight := min(deltaMemory(d.Size, largest), a.deltaBudget)
	if err := a.deltaMem.Acquire(ctx, weight); err != nil {
		return false, err
	}
	defer a.deltaMem.Release(weight)

	target := make([]byte, d.Size)
	if _, err := obj.ReadAt(target, 0); err != nil && err != io.EOF {
		return false, err
	}
	// A large target is encoded against its most similar base only, and none if no base
	// shares enough of it: encoding is what costs, and most same-path objects share little.
	var chunked chunks.Target
	if d.Size >= screenMin {
		chunked = chunks.Split(target)
	}
	var mostShared int64 // by any base, to log what screening turned away
	var best struct {
		base   Hash
		size   int64
		shared int64
		bytes  []byte
		delta  []byte
		params any
	}
	for _, c := range candidates {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		size, ok := sizes[c]
		if !ok {
			continue
		}
		var base bytes.Buffer
		base.Grow(int(size))
		if err := a.Build(ctx, c, &base); err != nil {
			a.logf("%s: delta base %s: %v", d.SHA256, c, err)
			continue
		}
		if chunked != nil {
			shared := chunked.Shared(base.Bytes())
			mostShared = max(mostShared, shared)
			if float64(shared) >= screenShared*float64(d.Size) && shared > best.shared {
				best.base, best.size, best.shared, best.bytes = c, size, shared, base.Bytes()
			}
			continue
		}
		delta, params, err := differ.Diff(base.Bytes(), target)
		if err != nil {
			a.logf("%s: delta against %s: %v", d.SHA256, c, err)
			continue
		}
		if best.delta == nil || len(delta) < len(best.delta) {
			best.base, best.size, best.delta, best.params = c, size, delta, params
		}
	}
	if chunked != nil && best.bytes == nil {
		a.logf("%s %s: no delta: bases share at most %.1f%% of it", d.SHA256, obj.Hint().Path, 100*float64(mostShared)/float64(d.Size))
	}
	if best.bytes != nil {
		delta, params, err := differ.Diff(best.bytes, target)
		best.bytes = nil
		if err != nil {
			a.logf("%s: delta against %s: %v", d.SHA256, best.base, err)
		} else {
			best.delta, best.params = delta, params
		}
	}
	if best.delta == nil {
		return false, nil
	}
	// Measured only now: most objects have no usable base, and this compresses the whole
	// object.
	alone, _, err := differ.Diff(nil, target)
	if err != nil {
		return false, err
	}
	if float64(len(best.delta)) > deltaWorth*float64(len(alone)) {
		return false, nil
	}
	if d, err = fullDigests(obj); err != nil {
		return false, err
	}
	em := &emitter{a: a, ctx: ctx}
	deltaRef, err := em.Raw(bytes.NewReader(best.delta))
	if err != nil {
		return false, err
	}
	params, err := json.Marshal(best.params)
	if err != nil {
		return false, err
	}
	if params, err = Canonical(params); err != nil {
		return false, err
	}
	rec := &Recipe{
		Schema: SchemaVersion,
		Target: TargetOf(d),
		Op:     differ.Op().String(),
		Params: params,
		Inputs: []InputSpec{RefTo(best.base, best.size), deltaRef},
		Meta:   &Meta{Analyzer: "delta", Tool: a.tool},
	}
	got, err := a.buildRecipe(ctx, rec, io.Discard, false)
	if err != nil || got.SHA256 != d.SHA256 || got.Size != d.Size {
		a.logf("%s: delta against %s does not rebuild it: %v", d.SHA256, best.base, err)
		return false, nil
	}
	if _, err := a.store.PutRecipe(rec); err != nil {
		return false, err
	}
	a.logf("%s %s: delta of %d bytes against %s (alone %d)", d.SHA256, obj.Hint().Path, len(best.delta), best.base, len(alone))
	return true, nil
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
	Tried, Deltas int
	Freed         int64
}

// Pack makes deltas for stored blobs against other objects found at the same path, as
// ingest does for new ones, and deletes each blob a delta replaces once its object is
// checked to build without it. It goes oldest first, so of two releases stored whole the
// older becomes a delta of the newer: the newest, the likeliest read, stays cheapest.
func (a *Archive) Pack(ctx context.Context) (PackReport, error) {
	var rep PackReport
	if a.reg.Differ() == nil {
		return rep, nil
	}
	err := a.store.PathGroups(func(hs []Hash) error {
		if len(hs) < 2 {
			return nil
		}
		for _, h := range hs {
			size, err := a.store.BlobSize(h)
			if err != nil {
				continue // not a blob: already a recipe
			}
			if rs, err := a.store.Recipes(h); err != nil || len(rs) > 0 {
				continue
			}
			// A base that needs h's blob could never let it go, and would only add a cycle.
			others := slices.DeleteFunc(slices.Clone(hs), func(x Hash) bool {
				if x == h {
					return true
				}
				p := a.planner()
				p.without = &h
				_, err := p.plan(x)
				return err != nil
			})
			if len(others) > deltaCandidates {
				others = others[len(others)-deltaCandidates:]
			}
			rep.Tried++
			err = a.batch(func() error {
				ok, err := a.deltaBlob(ctx, h, others)
				if err != nil || !ok {
					return err
				}
				rep.Deltas++
				if a.keepBlobs {
					return nil
				}
				freed, err := a.deleteIfBuildable(ctx, h, size)
				rep.Freed += freed
				return err
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	return rep, err
}

func (a *Archive) deltaBlob(ctx context.Context, h Hash, candidates []Hash) (bool, error) {
	bl, err := a.store.OpenBlob(h)
	if err != nil {
		return false, err
	}
	defer bl.Close()
	dg := NewDigester()
	if _, err := io.Copy(dg, io.NewSectionReader(bl, 0, bl.Size())); err != nil {
		return false, err
	}
	return a.tryDelta(ctx, &blobObject{bl, dg.Sum(), Hint{}}, candidates)
}

// deleteIfBuildable deletes h's blob if h still builds, verified, from what else is
// stored, so two objects can never end up as deltas of each other with neither stored.
func (a *Archive) deleteIfBuildable(ctx context.Context, h Hash, size int64) (int64, error) {
	p := a.planner()
	p.without = &h
	n, err := p.plan(h)
	if err != nil {
		a.logf("%s: keeping the blob: %v", h, err)
		return 0, nil
	}
	if _, err := a.run(ctx, n, io.Discard); err != nil {
		a.logf("%s: keeping the blob: %v", h, err)
		return 0, nil
	}
	return size, a.store.DeleteBlob(h)
}
