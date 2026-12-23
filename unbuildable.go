package reassemble

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// opsNote holds every op a recipe stored has named, so a store's ops are known without
// reading its recipes.
const opsNote = "ops"

// putRecipe stores r, noting its op first. It pins r's target and inputs, then checks that
// inputs this archive's work had not pinned already exist: one GC removed before the pin
// would otherwise be left referenced. (Those it had were pinned before they were used.)
func (a *Archive) putRecipe(r *Recipe) (Hash, error) {
	var ins []Hash
	for _, in := range r.Inputs {
		if in.Ref != nil {
			ins = append(ins, in.Ref.ID)
		}
	}
	fresh, err := a.pin(append([]Hash{r.Target.ID}, ins...)...)
	if err != nil {
		return Hash{}, err
	}
	fresh = slices.DeleteFunc(fresh, func(h Hash) bool { return h == r.Target.ID })
	if gone, err := a.missing(fresh); err != nil {
		return Hash{}, err
	} else if len(gone) > 0 {
		return Hash{}, fmt.Errorf("%w: %s, an input of a recipe for %s", ErrNotFound, gone[0], r.Target.ID)
	}
	if _, seen := a.opsNoted.Load(r.Op); !seen {
		if err := a.store.AddNote(opsNote, []string{r.Op}); err != nil {
			return Hash{}, err
		}
		a.opsNoted.Store(r.Op, true)
	}
	id, err := a.store.PutRecipe(r)
	if err != nil {
		return id, err
	}
	return id, a.realMembers(r)
}

// missing returns those of hs the store has neither a blob nor a recipe for.
func (a *Archive) missing(hs []Hash) ([]Hash, error) {
	if len(hs) == 0 {
		return nil, nil
	}
	if pl, ok := a.store.(PlanLookup); ok {
		sizes, recipes, err := pl.LookupForPlan(hs)
		if err != nil {
			return nil, err
		}
		var out []Hash
		for _, h := range hs {
			if _, ok := sizes[h]; !ok && len(recipes[h]) == 0 {
				out = append(out, h)
			}
		}
		return out, nil
	}
	var out []Hash
	for _, h := range hs {
		if ok, err := a.Exists(h); err != nil {
			return nil, err
		} else if !ok {
			out = append(out, h)
		}
	}
	return out, nil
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
// registry lacks. It reads a note, and every recipe only if an op is missing, to count them.
func (a *Archive) CheckOps() error {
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
	if err := a.eachSummary(context.Background(), func(int64) {}, func(r *RecipeSummary) error {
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
