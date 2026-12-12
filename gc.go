package reassemble

import (
	"bytes"
	"context"
)

// GCReport says what garbage collection changed.
type GCReport struct {
	Objects int // objects whose recipe set was examined and thinned
	Pruned  int // recipes dropped
}

// PruneRecipes drops, for each object with more than one recipe, every recipe another
// strictly dominates: one whose referenced inputs are a subset of the dropped recipe's and
// whose estimated build cost is no higher (equal recipes broken by ID, so one survives). The
// survivor needs no input the dropped recipe did not, so it builds the object whenever the
// dropped one could and the object stays buildable; it was verified when stored and its op is
// frozen, so nothing is rebuilt. A recipe whose op is not registered is never dropped and
// never dominates: a consumer may register it again, and its cost is unknown until then.
func (a *Archive) PruneRecipes(ctx context.Context) (GCReport, error) {
	var rep GCReport
	// AllRecipes' callback must not write while it reads, so gather the targets first.
	var targets []Hash
	seen := map[Hash]bool{}
	err := a.store.AllRecipes(func(r *Recipe) error {
		if h := r.Target.SHA256; !seen[h] {
			seen[h] = true
			targets = append(targets, h)
		}
		return nil
	})
	if err != nil {
		return rep, err
	}
	for _, h := range targets {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		rs, err := a.store.Recipes(h)
		if err != nil {
			return rep, err
		}
		if len(rs) < 2 {
			continue
		}
		cand, err := a.costRecipes(rs)
		if err != nil {
			return rep, err
		}
		var drop []Hash
		for _, b := range cand {
			for _, d := range cand {
				if d.id != b.id && dominates(d, b) {
					drop = append(drop, b.id)
					break
				}
			}
		}
		if len(drop) == 0 {
			continue
		}
		rep.Objects++
		err = a.batch(func() error {
			for _, id := range drop {
				if err := a.store.DeleteRecipe(h, id); err != nil {
					return err
				}
				rep.Pruned++
			}
			return nil
		})
		if err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// costedRecipe is a recipe reduced to what domination compares: its ID, its estimated build
// cost (inputs included), and the set of objects it references.
type costedRecipe struct {
	id     Hash
	cost   float64
	inputs map[Hash]bool
}

// costRecipes keeps only the plannable recipes: one whose op is unregistered or whose inputs
// are not all buildable is left out, so it is never dropped and cannot dominate.
func (a *Archive) costRecipes(rs []*Recipe) ([]costedRecipe, error) {
	p := a.planner()
	var out []costedRecipe
	for _, r := range rs {
		id, err := r.ID()
		if err != nil {
			return nil, err
		}
		n, err := p.planRecipe(r)
		if err != nil {
			continue
		}
		ins := map[Hash]bool{}
		for _, in := range r.Inputs {
			if in.Ref != nil {
				ins[in.Ref.SHA256] = true
			}
		}
		out = append(out, costedRecipe{id, n.cost, ins})
	}
	return out, nil
}

// dominates reports whether d strictly dominates b: d needs no input b does not, costs no
// more, and is better on some axis (fewer inputs or lower cost) or, when the two are equal,
// has the smaller ID. The relation is a strict partial order, so a recipe nothing dominates
// always remains to build the object.
func dominates(d, b costedRecipe) bool {
	if d.cost > b.cost || !subset(d.inputs, b.inputs) {
		return false
	}
	if len(d.inputs) < len(b.inputs) || d.cost < b.cost {
		return true
	}
	return bytes.Compare(d.id[:], b.id[:]) < 0
}

func subset(a, b map[Hash]bool) bool {
	if len(a) > len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}
