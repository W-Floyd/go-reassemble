package reassemble

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"sync"

	"golang.org/x/sync/errgroup"
)

// RelistReport says what Relist changed.
type RelistReport struct {
	Recipes int // that an earlier version listed
	Listed  int // brought up to date
	Failed  int // left as they were, the reason logged
	// Files and Empty are the files Listed gained: names of bytes stored already (hard
	// links), and empty ones, those stored compressed included.
	Files, Empty int
}

// relistBatch is how many objects' recipes Relist commits at once.
const relistBatch = 256

// Relist brings what containers' recipes list of their files (Meta's Entries and Empty) up to
// what their analyzers list now, for recipes from a version a Relister names. It reads the
// container's own bytes, never its members but for a few of at most RelistReads bytes, and
// changes only recipes' Meta: their IDs and every object stay. A recipe done is of the newer
// version, so a pass cut short goes on where it stopped, and one with nothing to do only reads
// the recipes. Rescan does this first.
func (a *Archive) Relist(ctx context.Context) (RelistReport, error) {
	defer a.writing()()
	if _, ok := a.store.(MetaReplacer); !ok {
		return RelistReport{}, errors.New("reassemble: the store cannot replace a recipe's meta")
	}
	rls := a.relisters(a.analyzers())
	var todo []Hash
	seen := map[Hash]bool{}
	_, t := a.countTask(ctx, "plan", "recipes", "recipes", 0)
	err := a.eachSummary(ctx, func(n int64) { t.Set(0, n) }, func(r *RecipeSummary) error {
		if rls.of(r.Meta) != nil && !seen[r.Target.ID] {
			seen[r.Target.ID] = true
			todo = append(todo, r.Target.ID)
		}
		t.Add(1)
		return ctx.Err()
	})
	t.End()
	if err != nil {
		return RelistReport{}, err
	}
	rep, _, err := a.relist(ctx, rls, todo)
	return rep, err
}

// eachSummary calls fn with every recipe's summary, and total first, if the store
// can tell, with how many there are, until ctx is done.
func (a *Archive) eachSummary(ctx context.Context, total func(int64), fn func(*RecipeSummary) error) error {
	if rs, ok := a.store.(RecipeSummarizer); ok {
		return rs.RecipeSummaries(ctx, total, fn)
	}
	return a.store.AllRecipes(func(r *Recipe) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		id, err := r.ID()
		if err != nil {
			return err
		}
		return fn(r.Summary(id))
	})
}

// relisterSet is Relisters, by name.
type relisterSet map[string]Analyzer

// relisters are ans's, none if the store cannot keep what they list.
func (a *Archive) relisters(ans analyzers) relisterSet {
	out := relisterSet{}
	if _, ok := a.store.(MetaReplacer); !ok {
		return out
	}
	for _, an := range ans.list {
		if _, ok := an.(Relister); ok {
			out[an.ID().Name] = an
		}
	}
	return out
}

// of is the analyzer to relist a recipe with meta m, nil if none is.
func (rls relisterSet) of(m *Meta) Analyzer {
	if m == nil {
		return nil
	}
	id, err := ParseOpID(m.Analyzer)
	if err != nil || rls[id.Name] == nil {
		return nil
	}
	if from, to := rls[id.Name].(Relister).Relists(); id.Version < from || id.Version >= to {
		return nil
	}
	return rls[id.Name]
}

// relisted raises, in prov (noteRecipe's), the versions of the objects done.
func (rls relisterSet) relisted(done []Hash, prov map[Hash]map[string]int) {
	for _, h := range done {
		for name, an := range rls {
			if from, to := an.(Relister).Relists(); prov[h][name] >= from && prov[h][name] < to {
				prov[h][name] = to
			}
		}
	}
}

// relist is Relist for the recipes of todo, returning the objects whose recipes are all done.
func (a *Archive) relist(ctx context.Context, rls relisterSet, todo []Hash) (rep RelistReport, done []Hash, err error) {
	if len(todo) == 0 {
		return rep, nil, ctx.Err()
	}
	type change struct {
		target, id   Hash
		meta         *Meta
		files, empty int // gained
	}
	prog := newCountProgress(a, "listing", todo)
	defer prog.stop()
	for len(todo) > 0 {
		group := todo[:min(relistBatch, len(todo))]
		todo = todo[len(group):]
		var mu sync.Mutex
		var changes []change
		var complete []Hash
		g, gctx := errgroup.WithContext(ctx)
		g.SetLimit(max(a.jobs, 1))
		for _, h := range group {
			g.Go(func() error {
				prog.begin(h)
				defer prog.end(h)
				rs, err := a.store.Recipes(h)
				if err != nil {
					return err
				}
				ok := true
				for _, r := range rs {
					an := rls.of(r.Meta)
					if an == nil {
						continue
					}
					id, err := r.ID()
					if err != nil {
						return err
					}
					m, err := a.listAgain(gctx, an, r)
					if cerr := gctx.Err(); cerr != nil {
						return cerr
					}
					mu.Lock()
					rep.Recipes++
					if err != nil {
						ok = false
						rep.Failed++
						a.logf("%s: %s cannot list its files again: %v", h, r.Meta.Analyzer, err)
					} else {
						was, now := len(r.Meta.Empty), len(m.Empty)
						for _, e := range m.Entries {
							if e.Empty { // no earlier version said so
								now++
							}
						}
						changes = append(changes, change{h, id, m, len(m.Entries) - len(r.Meta.Entries), now - was})
					}
					mu.Unlock()
				}
				if ok {
					mu.Lock()
					complete = append(complete, h)
					mu.Unlock()
				}
				return nil
			})
		}
		if err := g.Wait(); err != nil {
			return rep, done, err
		}
		if err := a.batch(func(a *Archive) error {
			for _, c := range changes {
				if err := a.store.(MetaReplacer).ReplaceMeta(c.target, c.id, c.meta); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return rep, done, err
		}
		done = append(done, complete...)
		for _, c := range changes {
			rep.Listed++
			rep.Files += c.files
			rep.Empty += c.empty
		}
	}
	return rep, done, nil
}

// listAgain returns r's meta as an, a Relister, lists its files now.
func (a *Archive) listAgain(ctx context.Context, an Analyzer, r *Recipe) (*Meta, error) {
	rl := an.(Relister)
	id, err := r.OpID()
	if err != nil {
		return nil, err
	}
	op, _ := a.reg.Op(id)
	lo, ok := op.(Layout)
	if !ok {
		return nil, fmt.Errorf("op %s has no layout", r.Op)
	}
	member := make([]bool, len(r.Inputs))
	for _, e := range r.Meta.Entries {
		if !rl.Structure(e.Kind) {
			member[e.Input] = true
		}
	}
	inputs := make([]Input, len(r.Inputs))
	for i, in := range r.Inputs {
		if in.Ref == nil {
			inputs[i] = inlineInput(in.Data)
			continue
		}
		li := &lazyInput{a: a, ctx: ctx, ref: *in.Ref}
		defer li.close()
		inputs[i] = li
	}
	segs, err := lo.Layout(r.Params, inputs, r.Target.Size)
	if err != nil {
		return nil, err
	}
	sk := &skeleton{ctx: ctx, target: r.Target, inputs: inputs, member: member, segs: segs, ends: make([]int64, len(segs))}
	var end int64
	for i, s := range segs {
		if s.Len <= 0 || s.Input >= int64(len(inputs)) {
			return nil, fmt.Errorf("segment %d is not of an input", i)
		}
		end += s.Len
		sk.ends[i] = end
	}
	if end != r.Target.Size {
		return nil, fmt.Errorf("lays out %d bytes of %d", end, r.Target.Size)
	}
	em := &relistEmitter{rl: rl, left: map[relistChild][]InputSpec{}}
	for _, e := range r.Meta.Entries {
		if in := r.Inputs[e.Input]; in.Ref != nil {
			k := em.key(e.Path, e.Kind, in.Ref.Size)
			em.left[k] = append(em.left[k], in)
		}
	}
	p, err := an.Analyze(ctx, sk, em)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errors.New("proposed nothing")
	}
	m := *r.Meta
	_, to := rl.Relists()
	m.Analyzer = OpID{an.ID().Name, to}.String()
	m.Empty = p.Empty
	if m.Entries, err = matchEntries(r, p, rl); err != nil {
		return nil, err
	}
	return &m, nil
}

// matchEntries is p's entries as r's inputs number them, each of r's own among them.
func matchEntries(r *Recipe, p *Proposal, rl Relister) ([]Entry, error) {
	type named struct {
		path string
		ref  Ref
	}
	old := map[named][]int{} // r's entries, those of structure by kind
	byRef := map[Ref]int{}
	for i, in := range slices.Backward(r.Inputs) {
		if in.Ref != nil {
			byRef[*in.Ref] = i
		}
	}
	key := func(e Entry, ref Ref) named {
		if rl.Structure(e.Kind) {
			return named{"\x00" + e.Kind, ref}
		}
		return named{e.Path, ref}
	}
	for i, e := range r.Meta.Entries {
		if in := r.Inputs[e.Input]; in.Ref != nil {
			k := key(e, *in.Ref)
			old[k] = append(old[k], i)
		}
	}
	var out []Entry
	kept := 0
	for _, e := range p.Entries {
		ref := p.Inputs[e.Input].Ref
		if ref == nil {
			return nil, fmt.Errorf("%s is inline", e.Path)
		}
		k := key(e, *ref)
		if is := old[k]; len(is) > 0 {
			was := r.Meta.Entries[is[0]]
			old[k] = is[1:]
			kept++
			e.Input = was.Input
			e.Path = was.Path // structure's is of the container's own path when it was stored
		} else {
			i, ok := byRef[*ref]
			if !ok {
				return nil, fmt.Errorf("%s is no input", e.Path)
			}
			e.Input = i
		}
		out = append(out, e)
	}
	if kept != len(r.Meta.Entries) {
		return nil, fmt.Errorf("%d of the %d entries listed before are not among those listed now", len(r.Meta.Entries)-kept, len(r.Meta.Entries))
	}
	return out, nil
}

// renewMeta gives the stored recipe id r's meta, r being the same recipe found again by a
// newer version of the analyzer that found it.
func (a *Archive) renewMeta(r *Recipe, id Hash) error {
	mr, ok := a.store.(MetaReplacer)
	if !ok || r.Meta == nil {
		return nil
	}
	rs, err := a.recipesWhere(r.Target.ID, func(x *Recipe) bool { return x.Meta != nil && x.Meta.Analyzer != r.Meta.Analyzer })
	if err != nil || rs[id] == nil {
		return err
	}
	was, err := ParseOpID(rs[id].Meta.Analyzer)
	if err != nil {
		return nil
	}
	now, err := ParseOpID(r.Meta.Analyzer)
	if err != nil || was.Name != now.Name || was.Version > now.Version {
		return nil
	}
	return mr.ReplaceMeta(r.Target.ID, id, r.Meta)
}

// lazyInput is a stored object, planned and pinned at its first read.
type lazyInput struct {
	a       *Archive
	ctx     context.Context
	ref     Ref
	in      *nodeInput
	release func()
}

func (l *lazyInput) node() (*nodeInput, error) {
	if l.in != nil {
		return l.in, nil
	}
	release, err := l.a.pinRead(l.ref.ID)
	if err != nil {
		return nil, err
	}
	n, err := l.a.planFor(l.ctx, l.ref.ID)
	if err != nil {
		release()
		return nil, err
	}
	l.in, l.release = &nodeInput{a: l.a, ctx: withPath(l.ctx), n: n}, release
	return l.in, nil
}

func (l *lazyInput) close() {
	if l.in != nil {
		l.in.close()
		l.release()
	}
}

func (l *lazyInput) Size() int64  { return l.ref.Size }
func (l *lazyInput) Stored() bool { return false }

func (l *lazyInput) Open() (io.ReadCloser, error) {
	in, err := l.node()
	if err != nil {
		return nil, err
	}
	return in.Open()
}

func (l *lazyInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	in, err := l.node()
	if err != nil {
		return nil, err
	}
	return in.OpenRange(off, n)
}

func (l *lazyInput) ReaderAt() (io.ReaderAt, error) {
	in, err := l.node()
	if err != nil {
		return nil, err
	}
	return in.ReaderAt()
}

// skeleton is a container read from its recipe with its members, over RelistReads bytes, as
// zeros. It is read from one goroutine.
type skeleton struct {
	ctx    context.Context
	target Target
	inputs []Input
	member []bool // of inputs
	segs   []Segment
	ends   []int64 // where each ends
}

func (s *skeleton) Size() int64      { return s.target.Size }
func (s *skeleton) Digests() Digests { return s.target.Digests() }
func (s *skeleton) Hint() Hint       { return Hint{} }
func (s *skeleton) Unread()          {}

func (s *skeleton) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("reassemble: negative offset")
	}
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	n := 0
	for i := sort.Search(len(s.ends), func(i int) bool { return s.ends[i] > off }); n < len(p) && i < len(s.segs); i++ {
		sg := s.segs[i]
		at := off + int64(n) - (s.ends[i] - sg.Len) // in the segment
		b := p[n:min(int64(len(p)), int64(n)+sg.Len-at)]
		if sg.Input < 0 || s.member[sg.Input] && s.inputs[sg.Input].Size() > RelistReads {
			clear(b)
		} else {
			ra, err := s.inputs[sg.Input].ReaderAt()
			if err != nil {
				return n, err
			}
			if err := readFull(ra, b, sg.Off+at); err != nil {
				return n, err
			}
		}
		n += len(b)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// relistEmitter answers an analyzer's children with the inputs the recipe has for them,
// storing nothing.
type relistEmitter struct {
	rl   Relister
	left map[relistChild][]InputSpec // of the recipe's entries, in order, not yet handed out
}

type relistChild struct {
	path, kind string
	size       int64
}

// key leaves out the path of an entry of structure, which is named after its container.
func (e *relistEmitter) key(path, kind string, size int64) relistChild {
	if e.rl.Structure(kind) {
		path = ""
	}
	return relistChild{path, kind, size}
}

func (e *relistEmitter) Child(r io.Reader, hint Hint) (InputSpec, error) {
	sec, ok := r.(interface{ Size() int64 })
	if !ok {
		return InputSpec{}, fmt.Errorf("%s: of unknown size", hint.Path)
	}
	k := e.key(hint.Path, hint.Kind, sec.Size())
	ins := e.left[k]
	if len(ins) == 0 {
		return InputSpec{}, fmt.Errorf("%s: its recipe lists no such member of %d bytes", hint.Path, sec.Size())
	}
	e.left[k] = ins[1:]
	return ins[0], nil
}

func (e *relistEmitter) ChildAsync(r io.Reader, hint Hint) func() (InputSpec, error) {
	in, err := e.Child(r, hint)
	return func() (InputSpec, error) { return in, err }
}

// Raw's bytes are the container's own, which no entry names.
func (e *relistEmitter) Raw(io.Reader) (InputSpec, error) { return RefTo(Hash{}, 0), nil }

func (e *relistEmitter) Data(b []byte) (InputSpec, error) {
	return InputSpec{Data: bytes.Clone(b)}, nil
}

func (e *relistEmitter) View(io.Reader, Hint, OpID, any) (InputSpec, error) {
	return InputSpec{}, errors.New("reassemble: no views while relisting")
}

func (e *relistEmitter) Known(Digest) ([]InputSpec, error) { return nil, nil }
func (e *relistEmitter) Remember(string, ...string) error  { return nil }
func (e *relistEmitter) Recall(string) ([]string, error)   { return nil, nil }
func (e *relistEmitter) HoldForProof(int64) bool           { return false }
