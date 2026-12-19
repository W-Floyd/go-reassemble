package reassemble

import "context"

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

// Saved is the share of RefBytes the store does not take on disk: 0.6 when 100 GB ingested
// takes 40 GB. 0 if Stored is unknown.
func (s Stats) Saved() float64 {
	if s.Stored < 0 || s.RefBytes == 0 {
		return 0
	}
	return 1 - float64(s.Stored)/float64(s.RefBytes)
}

// Stats reports what the store holds, from its index: no blob is read. Expect seconds on a
// store of hundreds of thousands of objects.
func (a *Archive) Stats(ctx context.Context) (Stats, error) {
	st := Stats{Recipes: map[string]OpStats{}, Stored: -1}
	refs, err := a.store.Refs()
	if err != nil {
		return st, err
	}
	st.Refs = len(refs)
	named := map[Hash]bool{}
	for _, h := range refs {
		if named[h] {
			continue
		}
		named[h] = true
		size, err := a.Size(h)
		if err != nil {
			return st, err
		}
		st.RefBytes += size
	}
	objects := map[Hash]bool{}
	blobs := map[Hash]int64{}
	if err := a.store.Blobs(func(h Hash, size int64) error {
		blobs[h], objects[h] = size, true
		st.BlobBytes += size
		return nil
	}); err != nil {
		return st, err
	}
	st.Blobs = len(blobs)
	stored := map[Hash]int64{}
	if ss, ok := a.store.(StoredSizer); ok {
		st.Stored = 0
		if err := ss.StoredSizes(func(h Hash, n int64) error {
			stored[h] = n
			st.Stored += n
			return nil
		}); err != nil {
			return st, err
		}
	}
	differ := ""
	if d := a.reg.Differ(); d != nil {
		differ = d.Op().String()
	}
	patches := map[Hash]bool{}
	if err := a.store.AllRecipes(func(r *Recipe) error {
		objects[r.Target.ID] = true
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
				st.Deltas.Bytes += p.Size
				st.Deltas.Stored += stored[p.ID]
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
		return nil
	}); err != nil {
		return st, err
	}
	st.Objects = len(objects)
	syn, err := a.syntheticSet()
	if err != nil {
		return st, err
	}
	for h := range objects {
		if err := ctx.Err(); err != nil {
			return st, err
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
			return st, err
		} else if len(as) == 0 {
			st.NoAliases++
		}
	}
	pathed := map[Hash]bool{}
	if err := a.store.PathRows(func(_ string, h Hash) error { pathed[h] = true; return nil }); err != nil {
		return st, err
	}
	for h := range pathed {
		size, ok := blobs[h]
		if !ok || size == 0 || size < a.deltaMin || size > maxDeltaInput {
			continue
		}
		if rs, err := a.store.Recipes(h); err != nil {
			return st, err
		} else if len(rs) > 0 {
			continue // kept beside a recipe, never packed
		}
		tried, err := a.store.Tried(h, triedDelta)
		if err != nil {
			return st, err
		}
		if len(tried) == 0 {
			st.Unpacked++
		}
	}
	if err := a.loadProvisional(); err != nil {
		return st, err
	}
	a.provMu.Lock()
	st.Provisional = len(a.prov)
	a.provMu.Unlock()
	st.ProvisionalHeld = a.provHeld.Load()
	if st.GC, err = a.GC(ctx, GCOptions{DryRun: true}); err != nil {
		return st, err
	}
	return st, nil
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
