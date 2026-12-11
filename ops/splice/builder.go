package splice

import (
	"bytes"
	"slices"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// minZeroRun is the shortest run of zeros in a literal that becomes a zero segment rather
// than residue bytes. Tar and cpio pad with zeros, and end archives with whole blocks of them.
const minZeroRun = 32

// Builder assembles a splice@1 proposal for a container, in output order. Bytes only the
// container holds (headers, directories) are collected into one residue input, placed
// first; it is inline when small and an object otherwise.
type Builder struct {
	segs    []Segment
	inputs  []reassemble.InputSpec // inputs other than the residue
	entries []reassemble.Entry
	residue bytes.Buffer
}

const residueInput = -2 // placeholder until Finish knows whether there is a residue

// Literal appends bytes taken from the container itself.
func (b *Builder) Literal(p []byte) {
	for len(p) > 0 {
		i := zeroRun(p)
		if i < 0 {
			b.addResidue(p)
			return
		}
		b.addResidue(p[:i])
		j := i
		for j < len(p) && p[j] == 0 {
			j++
		}
		b.Zeros(int64(j - i))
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

func (b *Builder) addResidue(p []byte) {
	if len(p) == 0 {
		return
	}
	b.add(Segment{residueInput, int64(b.residue.Len()), int64(len(p))})
	b.residue.Write(p)
}

func (b *Builder) Zeros(n int64) {
	if n > 0 {
		b.add(Segment{Zeros, 0, n})
	}
}

// Input appends n bytes of in from off, and returns in's index for Entry. The same input
// added twice gets one index.
func (b *Builder) Input(in reassemble.InputSpec, off, n int64) int {
	i := slices.IndexFunc(b.inputs, func(x reassemble.InputSpec) bool {
		return x.Ref != nil && in.Ref != nil && *x.Ref == *in.Ref
	})
	if i < 0 {
		i = len(b.inputs)
		b.inputs = append(b.inputs, in)
	}
	if n > 0 {
		b.add(Segment{int64(i), off, n})
	}
	return i
}

// Entry names input i (as Input returned it) for browsing.
func (b *Builder) Entry(i int, path, mode string) {
	b.entries = append(b.entries, reassemble.Entry{Input: i, Path: path, Mode: mode})
}

// add appends s, merging it into the last segment when they are contiguous.
func (b *Builder) add(s Segment) {
	if k := len(b.segs) - 1; k >= 0 {
		last := &b.segs[k]
		if last[0] == s[0] && (s[0] == Zeros || last[1]+last[2] == s[1]) {
			last[2] += s[2]
			return
		}
	}
	b.segs = append(b.segs, s)
}

// Finish stores the residue through emit and returns the proposal.
func (b *Builder) Finish(emit reassemble.Emitter) (*reassemble.Proposal, error) {
	shift := 0
	inputs := b.inputs
	if b.residue.Len() > 0 {
		var res reassemble.InputSpec
		var err error
		if b.residue.Len() <= reassemble.MaxInline {
			res, err = emit.Data(b.residue.Bytes())
		} else {
			res, err = emit.Raw(bytes.NewReader(b.residue.Bytes()))
		}
		if err != nil {
			return nil, err
		}
		shift = 1
		inputs = append([]reassemble.InputSpec{res}, inputs...)
	}
	segs := make([]Segment, len(b.segs))
	for i, s := range b.segs {
		switch {
		case s[0] == residueInput:
			s[0] = 0
		case s[0] >= 0:
			s[0] += int64(shift)
		}
		segs[i] = s
	}
	entries := make([]reassemble.Entry, len(b.entries))
	for i, e := range b.entries {
		e.Input += shift
		entries[i] = e
	}
	if inputs == nil {
		inputs = []reassemble.InputSpec{}
	}
	if segs == nil {
		segs = []Segment{}
	}
	return &reassemble.Proposal{Op: ID, Params: Params{segs}, Inputs: inputs, Entries: entries}, nil
}
