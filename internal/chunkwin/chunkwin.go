// Package chunkwin places a target's chunks in a base, for chunked deltas: each chunk's
// window is the base ranges it is diffed against, found from both sides' anchors
// (internal/anchors) without reading either.
package chunkwin

import "slices"

const (
	// Join is how far apart two anchor matches' shifts may be and place one window.
	Join = 64 << 10
	// Pad is how far a region of matches away from the chunk's placement reaches past them.
	Pad = 32 << 10
	// Span is the base bytes an anchor match is taken to cover.
	Span = 1 << 10
)

type match struct{ t, b int } // an anchor at target offset t is at base offset b

// Place gives each chunk of a target of tLen bytes its window in a base of bLen: margin
// either side of where most of its anchors found in the base say it sits, plus regions of
// the rest, padded, while the window stays within limit bytes; a chunk with none, centred where
// it sits scaled by the sizes. Windows are ranges in base order.
func Place(bOffs []int, bKeys []uint64, tOffs []int, tKeys []uint64, bLen, tLen, chunk, margin, limit int) [][][2]int {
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
	out := make([][][2]int, (tLen+chunk-1)/chunk)
	j := 0
	for c := range out {
		off, end := c*chunk, min(tLen, (c+1)*chunk)
		for j < len(ms) && ms[j].t < off {
			j++
		}
		k := j
		for k < len(ms) && ms[k].t < end {
			k++
		}
		out[c] = window(ms[j:k], off, end, bLen, tLen, margin, limit)
	}
	return out
}

func window(ms []match, off, end, bLen, tLen, margin, limit int) [][2]int {
	if len(ms) == 0 {
		// A base much larger than the target scales the chunk wide: no wider than limit.
		lo, hi := int(int64(off)*int64(bLen)/int64(tLen)), int(int64(end)*int64(bLen)/int64(tLen))
		mid, half := (lo+hi)/2, min((hi-lo)/2+margin, limit/2)
		lo, hi = clamp(mid-half, bLen), clamp(mid+half, bLen)
		if lo == hi { // a chunk past the end of a base that holds none of the target's anchors
			lo = clamp(bLen-limit, bLen)
		}
		return [][2]int{{lo, hi}}
	}
	in := slices.Clone(ms)
	slices.SortFunc(in, func(x, y match) int { return (x.b - x.t) - (y.b - y.t) })
	// Matches by shift (base offset less target offset), grouped while within Join of the
	// group's least.
	type group struct{ shift, last, n, lo, hi int }
	var gs []group
	for _, m := range in {
		d := m.b - m.t
		if k := len(gs) - 1; k >= 0 && d-gs[k].shift <= Join {
			g := &gs[k]
			g.last, g.n = d, g.n+1
			g.lo, g.hi = min(g.lo, m.b), max(g.hi, m.b+Span)
			continue
		}
		gs = append(gs, group{d, d, 1, m.b, m.b + Span})
	}
	slices.SortStableFunc(gs, func(x, y group) int { return y.n - x.n })
	top := gs[0]
	out := [][2]int{{clamp(off+top.shift-margin, bLen), clamp(end+top.last+margin, bLen)}}
	total := out[0][1] - out[0][0]
	for _, g := range gs[1:] {
		r := [2]int{clamp(g.lo-Pad, bLen), clamp(g.hi+Pad, bLen)}
		if total+r[1]-r[0] > limit {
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

func clamp(x, n int) int { return min(max(x, 0), n) }
