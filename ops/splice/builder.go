package splice

import (
	"bytes"
	"slices"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/splicelayout"
)

// Builder assembles a splice@1 proposal for a container, in output order. Bytes only the
// container holds (headers, directories) are collected into one residue input, placed
// first; it is inline when small and an object otherwise.
type Builder struct {
	l       splicelayout.Layout
	inputs  []slot // inputs other than the residue
	entries []reassemble.Entry
	empty   []reassemble.EmptyFile
}

// slot is an input, or one still being stored (Pending) that Finish waits for.
type slot struct {
	in   reassemble.InputSpec
	wait func() (reassemble.InputSpec, error)
}

// Literal appends bytes taken from the container itself.
func (b *Builder) Literal(p []byte) { b.l.Literal(p) }

func (b *Builder) Zeros(n int64) { b.l.Zeros(n) }

// Input appends n bytes of in from off, and returns in's index for Entry. The same input
// added twice gets one index.
func (b *Builder) Input(in reassemble.InputSpec, off, n int64) int {
	i := slices.IndexFunc(b.inputs, func(x slot) bool {
		return x.wait == nil && x.in.Ref != nil && in.Ref != nil && *x.in.Ref == *in.Ref
	})
	if i < 0 {
		i = len(b.inputs)
		b.inputs = append(b.inputs, slot{in: in})
	}
	if n > 0 {
		b.l.Add([3]int64{int64(i), off, n})
	}
	return i
}

// Pending appends all n bytes of an input still being stored, as Emitter.ChildAsync returns
// it, and returns its index for Entry. Finish waits for it, and gives it the index Input
// would have: the proposal is the same as if each had been stored in turn.
func (b *Builder) Pending(wait func() (reassemble.InputSpec, error), n int64) int {
	i := len(b.inputs)
	b.inputs = append(b.inputs, slot{wait: wait})
	if n > 0 {
		b.l.Add([3]int64{int64(i), 0, n})
	}
	return i
}

// resolve waits for the pending inputs, in order, and merges each into the first input with
// the same ref, renumbering segments and entries to match.
func (b *Builder) resolve() error {
	var inputs []reassemble.InputSpec
	index := make([]int64, len(b.inputs))
	for i, sl := range b.inputs {
		in := sl.in
		if sl.wait != nil {
			var err error
			if in, err = sl.wait(); err != nil {
				return err
			}
		}
		j := slices.IndexFunc(inputs, func(x reassemble.InputSpec) bool {
			return x.Ref != nil && in.Ref != nil && *x.Ref == *in.Ref
		})
		if j < 0 {
			j = len(inputs)
			inputs = append(inputs, in)
		}
		index[i] = int64(j)
	}
	segs := b.l.Segs
	b.l.Segs = nil
	for _, s := range segs {
		if s[0] >= 0 {
			s[0] = index[s[0]]
		}
		b.l.Add(s)
	}
	for k := range b.entries {
		b.entries[k].Input = int(index[b.entries[k].Input])
	}
	b.inputs = make([]slot, len(inputs))
	for i, in := range inputs {
		b.inputs[i] = slot{in: in}
	}
	return nil
}

// Entry names input i (as Input returned it) for browsing; e.Input is ignored.
func (b *Builder) Entry(i int, e reassemble.Entry) {
	e.Input = i
	b.entries = append(b.entries, e)
}

// Empty lists a file of no bytes.
func (b *Builder) Empty(path, mode string) {
	b.empty = append(b.empty, reassemble.EmptyFile{Path: path, Mode: mode})
}

// Finish stores the residue through emit and returns the proposal.
func (b *Builder) Finish(emit reassemble.Emitter) (*reassemble.Proposal, error) {
	if err := b.resolve(); err != nil {
		return nil, err
	}
	shift := 0
	var inputs []reassemble.InputSpec
	for _, sl := range b.inputs {
		inputs = append(inputs, sl.in)
	}
	final := b.l.Final()
	if res := b.l.Residue.Bytes(); len(inputs) == 0 && len(res) > reassemble.MaxInline {
		// Maybe the whole object, which cannot be its own input.
		head, err := emit.Data(res[:reassemble.MaxInline])
		if err != nil {
			return nil, err
		}
		rest, err := emit.Raw(bytes.NewReader(res[reassemble.MaxInline:]))
		if err != nil {
			return nil, err
		}
		inputs = []reassemble.InputSpec{head, rest}
		final = splicelayout.CutResidue(final, reassemble.MaxInline)
	} else if len(res) > 0 {
		var in reassemble.InputSpec
		var err error
		if len(res) <= reassemble.MaxInline {
			in, err = emit.Data(res)
		} else {
			in, err = emit.Raw(bytes.NewReader(res))
		}
		if err != nil {
			return nil, err
		}
		shift = 1
		inputs = append([]reassemble.InputSpec{in}, inputs...)
	}
	segs := []Segment{}
	for _, s := range final {
		segs = append(segs, Segment(s))
	}
	entries := make([]reassemble.Entry, len(b.entries))
	for i, e := range b.entries {
		e.Input += shift
		entries[i] = e
	}
	if inputs == nil {
		inputs = []reassemble.InputSpec{}
	}
	return &reassemble.Proposal{Op: ID, Params: Params{segs}, Inputs: inputs, Entries: entries, Empty: b.empty}, nil
}
