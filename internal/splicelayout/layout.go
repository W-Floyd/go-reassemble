// Package splicelayout lays out splice@1 segments. splice.Builder and the archive's assembly
// of streamed containers share it: a container's recipe must come out the same either way.
package splicelayout

import "bytes"

const (
	// Zeros is the segment input that stands for zero bytes, as in splice@1.
	Zeros = -1
	// Residue stands for the residue input until Final numbers it.
	Residue = -2
)

// minZeroRun is the shortest run of zeros in a literal that becomes a zero segment rather
// than residue bytes. Tar and cpio pad with zeros, and end archives with whole blocks of them.
const minZeroRun = 32

// Layout is segments in output order, and the residue: the bytes only the container holds.
type Layout struct {
	Segs    [][3]int64 // input, offset, length
	Residue bytes.Buffer
}

// Literal appends bytes taken from the container itself.
func (l *Layout) Literal(p []byte) {
	for len(p) > 0 {
		i := zeroRun(p)
		if i < 0 {
			l.addResidue(p)
			return
		}
		l.addResidue(p[:i])
		j := i
		for j < len(p) && p[j] == 0 {
			j++
		}
		l.Zeros(int64(j - i))
		p = p[j:]
	}
}

// zeroRun returns where the first run of at least minZeroRun zeros starts, or -1.
func zeroRun(p []byte) int {
	run := 0
	for i, c := range p {
		if c != 0 {
			run = 0
			continue
		}
		if run++; run == minZeroRun {
			return i - minZeroRun + 1
		}
	}
	return -1
}

func (l *Layout) addResidue(p []byte) {
	if len(p) == 0 {
		return
	}
	l.Add([3]int64{Residue, int64(l.Residue.Len()), int64(len(p))})
	l.Residue.Write(p)
}

func (l *Layout) Zeros(n int64) {
	if n > 0 {
		l.Add([3]int64{Zeros, 0, n})
	}
}

// Add appends s, merging it into the last segment when they are contiguous.
func (l *Layout) Add(s [3]int64) {
	if k := len(l.Segs) - 1; k >= 0 {
		last := &l.Segs[k]
		if last[0] == s[0] && (s[0] == Zeros || last[1]+last[2] == s[1]) {
			last[2] += s[2]
			return
		}
	}
	l.Segs = append(l.Segs, s)
}

// Final returns the segments numbered as the recipe's inputs: the residue, if there is
// one, is input 0 and the rest follow it.
func (l *Layout) Final() [][3]int64 {
	shift := int64(0)
	if l.Residue.Len() > 0 {
		shift = 1
	}
	segs := make([][3]int64, len(l.Segs))
	for i, s := range l.Segs {
		switch {
		case s[0] == Residue:
			s[0] = 0
		case s[0] >= 0:
			s[0] += shift
		}
		segs[i] = s
	}
	return segs
}

// CutResidue renumbers segs, Final's of a layout with no input but its residue, for the
// residue as two inputs: its first n bytes and the rest.
func CutResidue(segs [][3]int64, n int64) [][3]int64 {
	var out [][3]int64
	for _, s := range segs {
		switch {
		case s[0] == Zeros || s[1]+s[2] <= n:
			out = append(out, s)
		case s[1] >= n:
			out = append(out, [3]int64{1, s[1] - n, s[2]})
		default:
			out = append(out, [3]int64{0, s[1], n - s[1]}, [3]int64{1, 0, s[1] + s[2] - n})
		}
	}
	return out
}
