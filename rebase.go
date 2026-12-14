package reassemble

import "fmt"

// RebaseKind says which namespace a Rebase renames in: ops and analyzers may share a name.
type RebaseKind int

const (
	RebaseOp RebaseKind = iota
	RebaseAnalyzer
)

func (k RebaseKind) String() string {
	if k == RebaseAnalyzer {
		return "analyzer"
	}
	return "op"
}

// Rebase renames version From of an op or analyzer to To in a store, once: what development
// numbered up is numbered down again, the work done under From kept. Records of other
// versions are dropped, as no code reads them any more. A store holding a recipe made by an
// older version of an analyzer, or one built by another version of an op, is refused: rescan
// it (or rebuild what needs that op) with the binary that still knows From first.
type Rebase struct {
	Kind     RebaseKind
	Name     string
	From, To int
}

// Key is the store setting that marks r applied.
func (r Rebase) Key() string { return fmt.Sprintf("rebased %s %s@%d>%d", r.Kind, r.Name, r.From, r.To) }

func (r Rebase) String() string {
	return fmt.Sprintf("%s %s@%d to @%d", r.Kind, r.Name, r.From, r.To)
}
