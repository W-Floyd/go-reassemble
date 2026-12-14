package reassemble

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
)

// Registry holds the ops and analyzers an archive can use. Built-in op names have no dot;
// third-party ones should contain one ("example.com/vendorpkg") so they never collide.
type Registry struct {
	ops       map[OpID]Op
	analyzers []registeredAnalyzer
	differ    Differ
	rebases   []Rebase
}

// Differ makes deltas: Diff returns a delta that, with base, builds target through the
// differ's op, and that op's params. Diff(nil, target) is target compressed on its own,
// the cost a delta has to beat.
type Differ interface {
	Op() OpID
	Diff(base, target []byte) (delta []byte, params any, err error)
}

// SetDiffer chooses how deltas between similar objects are made; nil turns them off.
func (r *Registry) SetDiffer(d Differ) { r.differ = d }

func (r *Registry) Differ() Differ { return r.differ }

type registeredAnalyzer struct {
	a        Analyzer
	priority int
}

func NewRegistry() *Registry { return &Registry{ops: map[OpID]Op{}} }

// RegisterOp adds op; registering the same name and version twice is an error.
func (r *Registry) RegisterOp(op Op) error {
	id := op.ID()
	if _, err := ParseOpID(id.String()); err != nil {
		return err
	}
	if _, ok := r.ops[id]; ok {
		return fmt.Errorf("reassemble: op %s is already registered", id)
	}
	r.ops[id] = op
	return nil
}

func (r *Registry) Op(id OpID) (Op, bool) {
	op, ok := r.ops[id]
	return op, ok
}

// Ops returns every registered op, ordered by name and version.
func (r *Registry) Ops() []Op {
	ops := make([]Op, 0, len(r.ops))
	for _, op := range r.ops {
		ops = append(ops, op)
	}
	slices.SortFunc(ops, func(a, b Op) int {
		return cmp.Or(cmp.Compare(a.ID().Name, b.ID().Name), cmp.Compare(a.ID().Version, b.ID().Version))
	})
	return ops
}

// Clone returns a registry with the same ops, analyzers and differ, to extend without
// changing r.
func (r *Registry) Clone() *Registry {
	return &Registry{ops: maps.Clone(r.ops), analyzers: slices.Clone(r.analyzers), differ: r.differ, rebases: slices.Clone(r.rebases)}
}

// AddRebases declares version resets a store opened with this registry must have had.
func (r *Registry) AddRebases(rs ...Rebase) { r.rebases = append(r.rebases, rs...) }

// Rebases are the resets AddRebases declared.
func (r *Registry) Rebases() []Rebase { return slices.Clone(r.rebases) }

// RegisterAnalyzer adds a; higher priority is tried first, ties in registration order.
func (r *Registry) RegisterAnalyzer(a Analyzer, priority int) error {
	for _, e := range r.analyzers {
		if e.a.ID() == a.ID() {
			return fmt.Errorf("reassemble: analyzer %s is already registered", a.ID())
		}
	}
	r.analyzers = append(r.analyzers, registeredAnalyzer{a, priority})
	slices.SortStableFunc(r.analyzers, func(x, y registeredAnalyzer) int { return y.priority - x.priority })
	return nil
}

// ReplaceAnalyzer puts a in place of the registered analyzer with its ID, at its priority:
// the same analyzer configured differently, such as with secrets.
func (r *Registry) ReplaceAnalyzer(a Analyzer) error {
	for i, e := range r.analyzers {
		if e.a.ID() == a.ID() {
			r.analyzers[i].a = a
			return nil
		}
	}
	return fmt.Errorf("reassemble: analyzer %s is not registered", a.ID())
}

// Analyzers returns the analyzers in the order ingest tries them.
func (r *Registry) Analyzers() []Analyzer {
	out := make([]Analyzer, len(r.analyzers))
	for i, e := range r.analyzers {
		out[i] = e.a
	}
	return out
}
