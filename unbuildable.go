package reassemble

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// opsNote holds every op a recipe stored has named, so a store's ops are known without
// reading its recipes; opsNotedNote ("1") says it covers recipes stored before it was kept.
const (
	opsNote      = "ops"
	opsNotedNote = "ops-noted"
)

// putRecipe stores r, noting its op first.
func (a *Archive) putRecipe(r *Recipe) (Hash, error) {
	if _, seen := a.opsNoted.Load(r.Op); !seen {
		if err := a.store.AddNote(opsNote, []string{r.Op}); err != nil {
			return Hash{}, err
		}
		a.opsNoted.Store(r.Op, true)
	}
	return a.store.PutRecipe(r)
}

// UnbuildableOpsError lists the ops the store's recipes name that the registry lacks, with how
// many recipes name each: an object built only through one cannot be read.
type UnbuildableOpsError map[string]int

func (e UnbuildableOpsError) Error() string {
	var b strings.Builder
	for i, op := range slices.Sorted(maps.Keys(e)) {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s (%d recipes)", op, e[op])
	}
	return "reassemble: this build has no op for " + b.String()
}

// CheckOps returns an UnbuildableOpsError if any recipe in the store names an op the
// registry lacks. It reads a note, unless the store predates it (once, every recipe) or an
// op is missing (every recipe, to count them).
func (a *Archive) CheckOps() error {
	noted, err := a.store.Note(opsNotedNote)
	if err != nil {
		return err
	}
	if len(noted) == 0 {
		ops := map[string]bool{}
		if err := a.store.AllRecipes(func(r *Recipe) error { ops[r.Op] = true; return nil }); err != nil {
			return err
		}
		if err := a.store.AddNote(opsNote, slices.Sorted(maps.Keys(ops))); err != nil {
			return err
		}
		if err := a.store.AddNote(opsNotedNote, []string{"1"}); err != nil {
			return err
		}
	}
	ops, err := a.store.Note(opsNote)
	if err != nil {
		return err
	}
	missing := UnbuildableOpsError{}
	for _, s := range ops {
		if id, err := ParseOpID(s); err != nil {
			missing[s] = 0
		} else if _, ok := a.reg.Op(id); !ok {
			missing[s] = 0
		}
	}
	if len(missing) == 0 {
		return nil
	}
	// A note outlives its recipes (gc): count what is left.
	if err := a.store.AllRecipes(func(r *Recipe) error {
		if _, ok := missing[r.Op]; ok {
			missing[r.Op]++
		}
		return nil
	}); err != nil {
		return err
	}
	maps.DeleteFunc(missing, func(_ string, n int) bool { return n == 0 })
	if len(missing) == 0 {
		return nil
	}
	return missing
}
