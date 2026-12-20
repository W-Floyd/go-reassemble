package reassemble

import (
	"context"
	"errors"

	"golang.org/x/sync/errgroup"
)

// Stats is what a store holds and what its decomposition, dedup and deltas save
// (Archive.Stats). Bytes are an object's own (uncompressed) unless named Stored: what the
// store takes on disk, -1 if the store cannot say.
type Stats struct {
	Refs     int
	RefBytes int64 // the objects refs name, each once: what was ingested
	Objects  int   // distinct objects: blobs and objects built by recipes
	Blobs    int
	// BlobBytes is the blobs' own bytes; Stored, what they take on disk, compressed: the
	// store's size, but for its index.
	BlobBytes, Stored int64
	Recipes           map[string]OpStats // by op: what each decomposed
	Deltas            DeltaStats
	// Synthetic objects (decomposing made up: a database's pages, a stream's corrections).
	Synthetic, SyntheticBlobs int
	SyntheticStored           int64
	GC                        GCReport // what gc would sweep now (a dry run)
	// Unpacked blobs pack would consider (recorded at a path, within its size limits) have
	// never been through it: pack's backlog. NoAliases are objects other than synthetic ones
	// still lacking their aliases: the alias step's backlog.
	Unpacked, NoAliases int
	// Provisional recipes, unproven, and the bytes kept for them until the aliases step
	// proves them.
	Provisional     int
	ProvisionalHeld int64
}

// OpStats is what recipes of one op build.
type OpStats struct {
	Recipes int
	Bytes   int64 // their targets'
}

// DeltaStats is what pack's deltas save: Targets bytes kept as Count deltas of Bytes (Stored
// on disk).
type DeltaStats struct {
	Count          int
	Targets, Bytes int64
	Stored         int64
}

// StoredSizer is a Store that can say what each blob takes on disk.
type StoredSizer interface {
	StoredSizes(fn func(h Hash, stored int64) error) error
}

// StatsCounter is a Store that counts Stats' per-object figures in a few set-based queries,
// not a query an object.
type StatsCounter interface {
	CountStats(ctx context.Context, q StatsQuery) (StatsCounts, error)
	// StoredSizesOf is StoredSizes for those of hs that are blobs.
	StoredSizesOf(ctx context.Context, hs []Hash, fn func(h Hash, stored int64) error) error
}

// StatsQuery is what CountStats counts by.
type StatsQuery struct {
	// An object is synthetic if noted (Store.Note) in Synthetic, by its String, and not in
	// Real.
	Synthetic, Real string
	// Unpacked counts the blobs recorded at a path, of MinSize to MaxSize bytes and not
	// empty, with neither a recipe nor a Tried record of TriedKind.
	TriedKind        string
	MinSize, MaxSize int64
}

// StatsCounts is what CountStats counts, as Stats has it.
type StatsCounts struct {
	Objects, Blobs            int
	BlobBytes, Stored         int64
	Synthetic, SyntheticBlobs int
	SyntheticStored           int64
	NoAliases, Unpacked       int
}

// Walker is a Store that streams its recipes and blobs, stopping when ctx is done; fn must
// not write. AllRecipes and Blobs read all first, and take no context.
type Walker interface {
	RecipeCount(ctx context.Context) (int, error)
	EachRecipe(ctx context.Context, fn func(*Recipe) error) error
	EachBlob(ctx context.Context, fn func(h Hash, size int64) error) error
}

// eachRecipe calls fn with every recipe until ctx is done.
func (a *Archive) eachRecipe(ctx context.Context, fn func(*Recipe) error) error {
	if w, ok := a.store.(Walker); ok {
		return w.EachRecipe(ctx, fn)
	}
	return a.store.AllRecipes(func(r *Recipe) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return fn(r)
	})
}

// eachBlob calls fn with every blob until ctx is done.
func (a *Archive) eachBlob(ctx context.Context, fn func(Hash, int64) error) error {
	if w, ok := a.store.(Walker); ok {
		return w.EachBlob(ctx, fn)
	}
	return a.store.Blobs(func(h Hash, size int64) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return fn(h, size)
	})
}

// Saved is the share of RefBytes the store does not take on disk: 0.6 when 100 GB ingested
// takes 40 GB. 0 if Stored is unknown.
func (s Stats) Saved() float64 {
	if s.Stored < 0 || s.RefBytes == 0 {
		return 0
	}
	return 1 - float64(s.Stored)/float64(s.RefBytes)
}

// Stats reports what the store holds, from its index: no blob is read. It walks the recipes
// once, a top task ("stats", counting recipes) its progress, beside a StatsCounter's counts:
// 6 s for a million objects on an fsstore with its index cached. A store without the counter
// is asked a query an object.
func (a *Archive) Stats(ctx context.Context) (Stats, error) {
	ctx, t := a.withTask(ctx, "stats", "store", 0)
	defer t.End()
	t.SetUnit("recipes")
	st := Stats{Recipes: map[string]OpStats{}, Stored: -1}
	refs, err := a.store.Refs()
	if err != nil {
		return st, err
	}
	st.Refs = len(refs)
	named := map[Hash]int64{} // its size, -1 until known
	for _, h := range refs {
		named[h] = -1
	}
	if w, ok := a.store.(Walker); ok {
		n, err := w.RecipeCount(ctx)
		if err != nil {
			return st, err
		}
		t.Set(0, int64(n))
	}
	// The counts and the walk are separate reads: side by side.
	counter, counted := a.store.(StatsCounter)
	var objects map[Hash]bool // without a counter
	var counts errgroup.Group
	wctx, cancel := context.WithCancel(ctx) // either failing stops the other
	defer cancel()
	if counted {
		counts.Go(func() error {
			c, err := counter.CountStats(wctx, StatsQuery{
				Synthetic: syntheticNote, Real: realNote,
				TriedKind: triedDelta, MinSize: a.deltaMin, MaxSize: maxDeltaInput,
			})
			if err != nil {
				cancel()
				return err
			}
			st.Objects, st.Blobs, st.BlobBytes, st.Stored = c.Objects, c.Blobs, c.BlobBytes, c.Stored
			st.Synthetic, st.SyntheticBlobs, st.SyntheticStored = c.Synthetic, c.SyntheticBlobs, c.SyntheticStored
			st.NoAliases, st.Unpacked = c.NoAliases, c.Unpacked
			return nil
		})
	} else {
		objects = map[Hash]bool{}
	}
	differ := ""
	if d := a.reg.Differ(); d != nil {
		differ = d.Op().String()
	}
	patches := map[Hash]bool{}
	var patchList []Hash
	g := newRecipeGraph(false)
	var walked int64
	err = a.eachRecipe(wctx, func(r *Recipe) error {
		walked++
		t.Set(walked, 0)
		if objects != nil {
			objects[r.Target.ID] = true
		}
		if n, ok := named[r.Target.ID]; ok && n < 0 {
			named[r.Target.ID] = r.Target.Size
		}
		o := st.Recipes[r.Op]
		o.Recipes++
		o.Bytes += r.Target.Size
		st.Recipes[r.Op] = o
		an := ""
		if r.Meta != nil {
			an = r.Meta.Analyzer
		}
		// A chunked delta is one delta, of its chunks' patches.
		if r.Op == differ && len(r.Inputs) == 2 && r.Inputs[1].Ref != nil {
			if p := r.Inputs[1].Ref; !patches[p.ID] {
				patches[p.ID] = true
				patchList = append(patchList, p.ID)
				st.Deltas.Bytes += p.Size
			}
			if an != metaChunk {
				st.Deltas.Count++
				st.Deltas.Targets += r.Target.Size
			}
		}
		if an == metaChunks {
			st.Deltas.Count++
			st.Deltas.Targets += r.Target.Size
		}
		return g.add(r, nil)
	})
	if err != nil {
		cancel()
	}
	// The first to fail cancelled the other.
	if cerr := counts.Wait(); cerr != nil && (err == nil || errors.Is(err, context.Canceled)) {
		return st, cerr
	} else if err != nil {
		return st, err
	}
	for h, n := range named {
		if err := ctx.Err(); err != nil {
			return st, err
		}
		if n < 0 {
			if n, err = a.Size(h); err != nil {
				return st, err
			}
		}
		st.RefBytes += n
	}
	if counted {
		if err := counter.StoredSizesOf(ctx, patchList, func(_ Hash, n int64) error {
			st.Deltas.Stored += n
			return nil
		}); err != nil {
			return st, err
		}
	} else if err := a.statsByObject(ctx, &st, objects, patches); err != nil {
		return st, err
	}
	if err := a.loadProvisional(); err != nil {
		return st, err
	}
	a.provMu.Lock()
	st.Provisional = len(a.prov)
	a.provMu.Unlock()
	st.ProvisionalHeld = a.provHeld.Load()
	if err := a.sweepGraph(ctx, true, g, &st.GC); err != nil {
		return st, err
	}
	return st, nil
}

// statsByObject is CountStats asked of a store an object at a time: objects are the recipes'
// targets, patches the deltas'.
func (a *Archive) statsByObject(ctx context.Context, st *Stats, objects, patches map[Hash]bool) error {
	blobs := map[Hash]int64{}
	if err := a.store.Blobs(func(h Hash, size int64) error {
		blobs[h], objects[h] = size, true
		st.BlobBytes += size
		return nil
	}); err != nil {
		return err
	}
	st.Blobs, st.Objects = len(blobs), len(objects)
	stored := map[Hash]int64{}
	if ss, ok := a.store.(StoredSizer); ok {
		st.Stored = 0
		if err := ss.StoredSizes(func(h Hash, n int64) error {
			stored[h] = n
			st.Stored += n
			return nil
		}); err != nil {
			return err
		}
	}
	for p := range patches {
		st.Deltas.Stored += stored[p]
	}
	syn, err := a.syntheticSet()
	if err != nil {
		return err
	}
	for h := range objects {
		if err := ctx.Err(); err != nil {
			return err
		}
		if syn[h] {
			st.Synthetic++
			if _, ok := blobs[h]; ok {
				st.SyntheticBlobs++
				st.SyntheticStored += stored[h]
			}
			continue
		}
		if as, err := a.store.Aliases(h); err != nil {
			return err
		} else if len(as) == 0 {
			st.NoAliases++
		}
	}
	pathed := map[Hash]bool{}
	if err := a.store.PathRows(func(_ string, h Hash) error { pathed[h] = true; return nil }); err != nil {
		return err
	}
	for h := range pathed {
		if err := ctx.Err(); err != nil {
			return err
		}
		size, ok := blobs[h]
		if !ok || size == 0 || size < a.deltaMin || size > maxDeltaInput {
			continue
		}
		if rs, err := a.store.Recipes(h); err != nil {
			return err
		} else if len(rs) > 0 {
			continue // kept beside a recipe, never packed
		}
		tried, err := a.store.Tried(h, triedDelta)
		if err != nil {
			return err
		}
		if len(tried) == 0 {
			st.Unpacked++
		}
	}
	return nil
}

// TotalsBackfiller is a Store that can learn the stored size of blobs it kept no size for.
type TotalsBackfiller interface {
	// BackfillTotals takes the stored size of each blob lacking one, from the blob itself.
	BackfillTotals() error
}

// Totals returns the store's blob count, bytes, and bytes on disk from running totals,
// without reading a blob or the blob table. In a store from before stored sizes were kept,
// Stored is short until CompleteTotals has run (Totals.Incomplete).
func (a *Archive) Totals() (Totals, error) { return a.store.Totals() }

// CompleteTotals gives every blob without one its stored size, once: a stat of each blob file.
// A store that keeps no such sizes has nothing to do. It is safe beside other work on the store.
func (a *Archive) CompleteTotals() error {
	if b, ok := a.store.(TotalsBackfiller); ok {
		return b.BackfillTotals()
	}
	return nil
}
