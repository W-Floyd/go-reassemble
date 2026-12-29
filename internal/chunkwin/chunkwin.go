// Package chunkwin places a target's chunks in a base, for chunked deltas: each chunk's
// window is the base ranges it is diffed against, found from both sides' anchors
// (internal/anchors) without reading either.
package chunkwin

import "slices"

// Join is how far apart two anchor matches' shifts may be and place one window.
const Join = 64 << 10

type match struct{ t, b int } // an anchor at target offset t is at base offset b

// Place gives each chunk of a target of tLen bytes its window in a base of bLen: margin
// either side of where most of its anchors found in the base say it sits; a chunk with none,
// centred where it sits scaled by the sizes, within limit bytes. Windows are ranges in base
// order. by is how many anchors agreed on each window: 0, it is only a guess.
//
// The window is that one range only. Padded ranges for the chunk's other matches, up to 16
// MiB, made four pairs of a trial's largest (0.6-2 GB) 0.07% larger in all, took 54% more
// CPU to diff, and decoded up to 13.6x the target's bytes in base frames to read, 1.4x
// without.
func Place(bOffs []int, bKeys []uint64, tOffs []int, tKeys []uint64, bLen, tLen, chunk, margin, limit int) (wins [][][2]int, by []int) {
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
	wins = make([][][2]int, (tLen+chunk-1)/chunk)
	by = make([]int, len(wins))
	j := 0
	for c := range wins {
		off, end := c*chunk, min(tLen, (c+1)*chunk)
		for j < len(ms) && ms[j].t < off {
			j++
		}
		k := j
		for k < len(ms) && ms[k].t < end {
			k++
		}
		wins[c], by[c] = window(ms[j:k], off, end, bLen, tLen, margin, limit)
	}
	return wins, by
}

func window(ms []match, off, end, bLen, tLen, margin, limit int) (win [][2]int, by int) {
	if len(ms) == 0 {
		// A base much larger than the target scales the chunk wide: no wider than limit.
		lo, hi := int(int64(off)*int64(bLen)/int64(tLen)), int(int64(end)*int64(bLen)/int64(tLen))
		mid, half := (lo+hi)/2, min((hi-lo)/2+margin, limit/2)
		lo, hi = clamp(mid-half, bLen), clamp(mid+half, bLen)
		if lo == hi { // a chunk past the end of a base that holds none of the target's anchors
			lo = clamp(bLen-limit, bLen)
		}
		return [][2]int{{lo, hi}}, 0
	}
	in := slices.Clone(ms)
	slices.SortFunc(in, func(x, y match) int { return (x.b - x.t) - (y.b - y.t) })
	// Matches by shift (base offset less target offset), grouped while within Join of the
	// group's least; the window is the largest group's.
	type group struct{ shift, last, n int }
	var top, g group
	for _, m := range in {
		d := m.b - m.t
		if g.n > 0 && d-g.shift <= Join {
			g.last, g.n = d, g.n+1
		} else {
			g = group{d, d, 1}
		}
		if g.n > top.n {
			top = g
		}
	}
	return [][2]int{{clamp(off+top.shift-margin, bLen), clamp(end+top.last+margin, bLen)}}, top.n
}

func clamp(x, n int) int { return min(max(x, 0), n) }
