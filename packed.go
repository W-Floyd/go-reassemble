package reassemble

import (
	"slices"
	"sort"
	"sync"
)

// PackOutcome is what pack made of a blob.
type PackOutcome uint8

const (
	PackPending PackOutcome = iota // not yet, or it was no blob any more
	PackDelta                      // a delta, in place of it
	PackAlone                      // kept whole: nothing like it
	PackWhole                      // kept whole: no delta worth storing, against what is like it
	PackTried                      // kept whole: searched by an earlier pack, against the same bases
)

func (o PackOutcome) String() string {
	return [...]string{"pending", "delta", "alone", "whole", "tried"}[o]
}

// PackTotals are a pack's outcomes so far.
type PackTotals struct {
	Deltas   int
	Was, Now int64 // bytes of the blobs that became deltas, and of those deltas
	Whole    int   // blobs kept whole
	Tried    int   // and those an earlier pack had tried
}

// PackedCell is the bytes of a cell's blobs by what became of them.
type PackedCell struct {
	Delta int64 // of blobs that became deltas
	Kept  int64 // of those deltas
	Alone int64
	Whole int64
	Tried int64
}

func (c *PackedCell) add(x PackedCell) {
	c.Delta, c.Kept, c.Alone, c.Whole, c.Tried = c.Delta+x.Delta, c.Kept+x.Kept, c.Alone+x.Alone, c.Whole+x.Whole, c.Tried+x.Tried
}

// PackedBlob is a blob of a pack.
type PackedBlob struct {
	ID      Hash
	Size    int64
	Outcome PackOutcome
	Base    Hash  // of a delta
	Kept    int64 // a delta's bytes
}

// packTally is what became of a pack's blobs, each at its place in the pack's chunks. The
// methods of a nil one do nothing.
type packTally struct {
	chunks *chunkMap // nil: too few blobs to show

	mu     sync.Mutex
	totals PackTotals
	blobs  []PackedBlob
	ends   []int64
	at     map[Hash]int
}

func newPackTally(blobs []Hash, sizes map[Hash]int64, chunks *chunkMap) *packTally {
	p := &packTally{chunks: chunks, at: make(map[Hash]int, len(blobs))}
	var end int64
	for i, h := range blobs {
		end += sizes[h]
		p.blobs, p.ends, p.at[h] = append(p.blobs, PackedBlob{ID: h, Size: sizes[h]}), append(p.ends, end), i
	}
	return p
}

func (p *packTally) settle(h Hash, o PackOutcome, base Hash, kept int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	i, ok := p.at[h]
	if !ok || p.blobs[i].Outcome != PackPending {
		return
	}
	b := &p.blobs[i]
	b.Outcome, b.Base, b.Kept = o, base, kept
	var c PackedCell
	switch o {
	case PackDelta:
		p.totals.Deltas++
		p.totals.Was += b.Size
		p.totals.Now += kept
		c.Delta, c.Kept = b.Size, kept
	case PackAlone:
		p.totals.Whole++
		c.Alone = b.Size
	case PackWhole:
		p.totals.Whole++
		c.Whole = b.Size
	case PackTried:
		p.totals.Tried++
		c.Tried = b.Size
	}
	p.chunks.pack(i, c)
}

func (p *packTally) sum() *PackTotals {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.totals
	return &t
}

// PackedAt is the blob at byte off of what task, a pack in flight, goes through, in the order
// its chunks are in.
func (a *Archive) PackedAt(task uint64, off int64) (PackedBlob, bool) {
	a.tasks.mu.Lock()
	t := a.tasks.m[task]
	a.tasks.mu.Unlock()
	if t == nil {
		return PackedBlob{}, false
	}
	p := t.packed.Load()
	if p == nil || off < 0 {
		return PackedBlob{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	i := sort.Search(len(p.ends), func(i int) bool { return p.ends[i] > off })
	if i == len(p.ends) {
		return PackedBlob{}, false
	}
	return p.blobs[i], true
}

// maxClimb bounds the objects FoundAt looks at: some are in thousands of others.
const maxClimb = 200

// FoundAt is a place h is found at: the nearest path it has in a container, or that has what
// decodes to it, and a ref over that. Either is "" if none is found; for a ref itself, name is.
func (a *Archive) FoundAt(h Hash) (name, ref string, err error) {
	type node struct {
		h    Hash
		name string
	}
	mi, _ := a.store.(MemberIndex)
	seen, queue := map[Hash]bool{h: true}, []node{{h: h}}
	push := func(h Hash, name string) {
		if !seen[h] && len(queue) < maxClimb {
			seen[h] = true
			queue = append(queue, node{h, name})
		}
	}
	for i := 0; i < len(queue); i++ {
		n := queue[i]
		refs, err := a.store.RefsOf(n.h)
		if err != nil {
			return "", "", err
		}
		if len(refs) > 0 {
			return n.name, refs[0], nil
		}
		if name == "" {
			name = n.name
		}
		if mi != nil {
			ms, err := mi.MembershipsOf(n.h)
			if err != nil {
				return "", "", err
			}
			for _, m := range ms {
				at := n.name
				if at == "" {
					at = m.Path
				}
				push(m.Container, at)
			}
		}
		if len(queue) == maxClimb {
			continue
		}
		ps, err := a.store.Parents(n.h)
		if err != nil {
			return "", "", err
		}
		for _, p := range ps {
			if seen[p] {
				continue
			}
			rs, err := a.store.Recipes(p)
			if err != nil {
				return "", "", err
			}
			if slices.ContainsFunc(rs, func(r *Recipe) bool {
				return !r.delta() && slices.ContainsFunc(r.Inputs, func(in InputSpec) bool { return in.Ref != nil && in.Ref.ID == n.h })
			}) {
				push(p, n.name)
			}
		}
	}
	return name, "", nil
}

// delta reports whether r is one of a delta's, whose base is no part of its target.
func (r *Recipe) delta() bool {
	if r.Meta == nil {
		return false
	}
	switch r.Meta.Analyzer {
	case metaDelta, metaChunks, metaChunk, metaWindow:
		return true
	}
	return false
}
