package reassemble

import (
	"context"

	"golang.org/x/sync/errgroup"
)

// provenAtOnce is how many provisional recipes VerifyIngested builds at once.
const provenAtOnce = 4

// VerifyIngested checks that h, which an ingest has just stored, can be built, and builds no more
// of it than that takes. Every recipe was proven as it was stored, so h builds if all it is made of
// is there, by the index, files' sizes included. Only what is still provisional is built, which
// settles it, on cores the ingests under way leave idle (but see FinishFirst). Verify builds it all.
func (a *Archive) VerifyIngested(ctx context.Context, h Hash) (Digests, error) {
	defer a.gateRelease()
	gate := a.gateUse()
	release, err := a.pinRead(h)
	if err != nil {
		return Digests{}, err
	}
	defer release()
	if ok, err := a.buildsKept(ctx, h); err != nil {
		return Digests{}, err
	} else if !ok {
		return a.verify(ctx, h, false, nil, gate) // says what is wrong
	}
	p := a.plannerFor(ctx)
	p.noHeld = true // what another ingest holds may never be stored
	_, p.task = a.countTask(ctx, "plan", h.String(), "objects", 0)
	n, err := p.plan(h)
	p.task.End()
	if err != nil {
		return Digests{}, err
	}
	levels := provisionalUnder(n)
	if len(levels) == 0 {
		return Digests{ID: h, Size: n.size}, nil
	}
	cctx, checks := a.startChecks(ctx, n, levels)
	defer checks.t.End()
	// Outermost first: building one builds, and so settles, those it reads whole.
	for _, ns := range levels {
		g, gctx := errgroup.WithContext(cctx)
		g.SetLimit(provenAtOnce)
		for _, n := range ns {
			g.Go(func() error {
				err := a.aliasOne(checks.start(gctx, n), n.hash, n.size, nil, nil, gate, nil, nil).err
				if err == nil {
					checks.done(n)
				}
				return err
			})
		}
		if err := g.Wait(); ctx.Err() != nil {
			return Digests{}, ctx.Err()
		} else if err != nil {
			checks.t.End()
			a.logf("%s: a provisional recipe under it does not build, so all of it is built: %v", h, err)
			return a.verify(ctx, h, false, nil, gate) // says what is wrong, and moves it to trash
		}
	}
	return Digests{ID: h, Size: n.size}, nil
}

// buildsKept is buildsNow, going by what is kept of the checks before.
func (a *Archive) buildsKept(ctx context.Context, h Hash) (bool, error) {
	count, end := a.countLate(ctx, h)
	defer end()
	whole := map[Hash]bool{}
	return (&buildCheck{ctx: ctx, count: count, base: func(ctx context.Context, hs []Hash) (map[Hash]bool, error) {
		return a.kept.among(ctx, a, hs, whole, count)
	}}).builds(a, h)
}

// provisionalUnder is what n's plan builds by provisional recipes, by how many others each is under.
func provisionalUnder(n *node) (levels [][]*node) {
	seen := map[*node]bool{}
	var walk func(n *node, depth int)
	walk = func(n *node, depth int) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		if n.provisional {
			if depth == len(levels) {
				levels = append(levels, nil)
			}
			levels[depth] = append(levels[depth], n)
			depth++
		}
		for _, in := range n.inputs {
			walk(in, depth)
		}
	}
	walk(n, 0)
	return levels
}
