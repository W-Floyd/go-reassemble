package reassemble

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"sync"

	"golang.org/x/sync/errgroup"
)

const (
	// leastPart is the least a part must be to be remembered: smaller ones are sooner built again.
	leastPart = 1 << 20
	// maxChecked bounds the parts remembered, all forgotten once there are more.
	maxChecked = 1 << 16
	// partsAtOnce is how many parts of an object are verified at once.
	partsAtOnce = 4
)

// checkedParts are the parts VerifyIngested has seen built right since the archive was opened, each
// by the way it was built (wayOf): one that would be built otherwise now is not among them.
type checkedParts struct {
	mu   sync.Mutex
	ok   map[Hash]struct{}
	busy map[Hash]chan struct{} // being built; closed when settled
}

// claim says whether way is known to build right, else gives what to wait for if another builds it,
// else has the caller build it, and settle it.
func (c *checkedParts) claim(way Hash) (known bool, wait chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.claimLocked(way)
}

func (c *checkedParts) claimLocked(way Hash) (known bool, wait chan struct{}) {
	if _, ok := c.ok[way]; ok {
		return true, nil
	}
	if ch := c.busy[way]; ch != nil {
		return false, ch
	}
	if c.busy == nil {
		c.busy = map[Hash]chan struct{}{}
	}
	c.busy[way] = make(chan struct{})
	return false, nil
}

func (c *checkedParts) settle(way Hash, right bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	close(c.busy[way])
	delete(c.busy, way)
	if !right {
		return
	}
	if c.ok == nil || len(c.ok) >= maxChecked {
		c.ok = map[Hash]struct{}{}
	}
	c.ok[way] = struct{}{}
}

// builtPart is an input of an object that is ranges of its inputs.
type builtPart struct {
	n     *node
	way   Hash
	keyed bool // it may be remembered by way
	sure  bool // and be taken as known: nothing under it is provisional
	whole bool // the object holds all of it, so is right only if it is
	segs  []int
	wait  chan struct{}
}

type way struct {
	id         Hash
	held, sure bool
}

// wayOf identifies how n is built: by which recipes, of which blobs. A blob read or a recipe
// chosen otherwise, anywhere under it, is another way.
func wayOf(n *node, seen map[*node]way) way {
	if w, ok := seen[n]; ok {
		return w
	}
	w := way{sure: !n.provisional, held: n.isHeld()}
	h := sha256.New()
	if n.recipe == nil {
		h.Write([]byte("blob"))
		h.Write(n.hash[:])
	} else {
		// Not the recipe's ID: encoding all those under one 5 GB zip took over 13 s.
		field := func(b []byte) {
			var n [8]byte
			binary.LittleEndian.PutUint64(n[:], uint64(len(b)))
			h.Write(n[:])
			h.Write(b)
		}
		h.Write([]byte("recipe"))
		h.Write(n.hash[:])
		field([]byte(n.recipe.Op))
		field(n.recipe.Params)
		for i, in := range n.inputs {
			if in == nil {
				h.Write([]byte("data"))
				field(n.recipe.Inputs[i].Data)
				continue
			}
			k := wayOf(in, seen)
			h.Write([]byte("made"))
			h.Write(in.hash[:])
			h.Write(k.id[:])
			w.held, w.sure = w.held || k.held, w.sure && k.sure
		}
	}
	h.Sum(w.id[:0])
	seen[n] = w
	return w
}

// partsOf are the parts n is ranges of, by its recipe, which was proven when it was stored: with
// each of them right, so is n. None if it is not made so.
func (a *Archive) partsOf(ctx context.Context, n *node) ([]*builtPart, []Segment, error) {
	lo, ok := n.op.(Layout)
	if !ok || n.recipe == nil || n.provisional {
		return nil, nil, nil
	}
	inputs := make([]Input, len(n.inputs))
	for i, c := range n.inputs {
		if c == nil {
			inputs[i] = inlineInput(n.recipe.Inputs[i].Data)
			continue
		}
		ni := &nodeInput{a: a, ctx: withPath(ctx), n: c}
		defer ni.close()
		inputs[i] = ni
	}
	segs, err := lo.Layout(n.recipe.Params, inputs, n.size)
	if err != nil {
		return nil, nil, err
	}
	var parts []*builtPart
	of, seen := map[Hash]*builtPart{}, map[*node]way{}
	for i, s := range segs {
		if s.Input < 0 || n.inputs[s.Input] == nil {
			continue
		}
		c := n.inputs[s.Input]
		p := of[c.hash]
		if p == nil {
			p = &builtPart{n: c}
			if c.size >= leastPart {
				w := wayOf(c, seen)
				p.way, p.keyed, p.sure = w.id, !w.held, w.sure
			}
			of[c.hash] = p
			parts = append(parts, p)
		}
		p.segs = append(p.segs, i)
		p.whole = p.whole || s.Off == 0 && s.Len == c.size
	}
	return parts, segs, nil
}

// VerifyIngested is Verify of an object an ingest has just stored, without aliases, on cores the
// ingests under way leave idle (but see FinishFirst): on all, with none. The parts of a container that it has verified
// since the archive was opened, in another, are not built again while they would be built the same
// way, nor those another call is building: it waits for that. If they are most of h, the rest is
// checked part by part, and h itself, whose recipe the ingest proved, is not hashed.
func (a *Archive) VerifyIngested(ctx context.Context, h Hash) (Digests, error) {
	defer a.gateRelease()
	gate := a.gateUse()
	release, err := a.pinRead(h)
	if err != nil {
		return Digests{}, err
	}
	defer release()
	p := a.plannerFor(ctx)
	p.noHeld = true // what another ingest holds may never be stored
	_, p.task = a.countTask(ctx, "plan", h.String(), "objects", 0)
	defer p.task.End() // if it has not
	n, err := p.plan(h)
	if err != nil {
		return Digests{}, err
	}
	parts, segs, err := a.partsOf(ctx, n)
	p.task.End()
	if err != nil {
		return Digests{}, err
	}
	if known := a.claimParts(n, parts); known != nil {
		err := a.verifyParts(ctx, n, parts, segs, known, gate)
		if err == nil {
			return Digests{ID: h, Size: n.size}, nil
		}
		if ctx.Err() != nil {
			return Digests{}, ctx.Err()
		}
		a.logf("%s: a part does not verify, so all of it is built: %v", h, err)
		return a.verify(ctx, h, false, nil, gate) // says what is wrong, and moves it to trash
	}
	right := false
	defer func() {
		for _, p := range parts {
			if p.keyed && p.whole && p.wait == nil {
				a.checked.settle(p.way, right)
			}
		}
	}()
	d, err := a.verifyPlanned(ctx, n, nil, nil, gate)
	right = err == nil
	return d, err
}

// claimParts returns those of n's parts that are known to be right, if they and those being built
// are most of n; else nil, n to be built whole. What of the rest no other call builds is the caller's
// to settle: of an n to be built whole, only those it holds whole.
func (a *Archive) claimParts(n *node, parts []*builtPart) map[*builtPart]bool {
	c := &a.checked
	c.mu.Lock()
	defer c.mu.Unlock()
	var had int64
	for _, p := range parts {
		if !p.keyed {
			continue
		}
		_, ok := c.ok[p.way]
		if ok && p.sure || c.busy[p.way] != nil {
			had += p.n.size
		}
	}
	known := map[*builtPart]bool{}
	most := had > n.size/2
	for _, p := range parts {
		if !p.keyed || !most && !p.whole {
			continue
		}
		if _, ok := c.ok[p.way]; ok && !p.sure {
			p.keyed = false // built again, to prove what is provisional
			continue
		}
		k, wait := c.claimLocked(p.way)
		if k && !most {
			p.keyed = false // known, and built again all the same
		} else if k {
			known[p] = true
		}
		p.wait = wait
	}
	if !most {
		return nil
	}
	return known
}

// verifyParts verifies those of n's parts not known to be right, those another call is building
// last. It settles those that are its own.
func (a *Archive) verifyParts(ctx context.Context, n *node, parts []*builtPart, segs []Segment, known map[*builtPart]bool, gate *idleGate) error {
	ctx, t := a.withTask(ctx, "verify", n.hash.String(), n.size)
	defer t.End()
	cells := layChunks(ctx, len(segs), func(i int) int64 { return segs[i].Len })
	if cells != nil {
		cells.anyOrder.Store(true)
	}
	at := make([]int64, len(segs))
	var off int64
	for i, s := range segs {
		at[i] = off
		off += s.Len
		if s.Input < 0 || n.inputs[s.Input] == nil {
			cells.set(i, ChunkDone)
			t.Add(s.Len)
		}
	}
	show := func(p *builtPart, s ChunkState) {
		for _, i := range p.segs {
			cells.set(i, s)
			if s >= ChunkDone {
				t.Add(segs[i].Len)
			}
		}
	}
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(partsAtOnce)
	build := func(p *builtPart) {
		g.Go(func() (err error) {
			if p.keyed {
				defer func() { a.checked.settle(p.way, err == nil) }()
			}
			if err := gctx.Err(); err != nil {
				return err
			}
			show(p, ChunkActive)
			if err := a.verifyPart(placeIn(gctx, at[p.segs[0]], segs[p.segs[0]].Len), p.n, gate); err != nil {
				return err
			}
			show(p, ChunkDone)
			return nil
		})
	}
	var later []*builtPart
	for _, p := range parts {
		switch {
		case known[p]:
			show(p, ChunkReused)
		case p.wait != nil:
			later = append(later, p)
		default:
			build(p)
		}
	}
	for _, p := range later {
		for p.wait != nil {
			t.waitElsewhere(true)
			select {
			case <-p.wait:
				t.waitElsewhere(false)
			case <-gctx.Done():
				if err := g.Wait(); err != nil {
					return err
				}
				return ctx.Err()
			}
			if !p.sure { // built by that call with what is provisional, which it proved or not
				p.keyed, p.wait = false, nil
				build(p)
				break
			}
			var ok bool
			if ok, p.wait = a.checked.claim(p.way); ok {
				show(p, ChunkReused)
			} else if p.wait == nil {
				build(p)
			}
		}
	}
	return g.Wait()
}

// verifyPart builds n, a part of what ctx's task is over, and checks its hash.
func (a *Archive) verifyPart(ctx context.Context, n *node, gate *idleGate) error {
	ah, w, admitted, err := a.newHasher(ctx, nil, n.size, gate, nil)
	if err != nil {
		return err
	}
	bctx, t := a.buildTask(ctx, n, n.size)
	_, err = a.execPlanned(bctx, n, &taskWriter{w, t}, digestNone)
	t.End()
	admitted()
	d, _ := ah.Sum()
	if err != nil {
		return err
	}
	return built(n, d)
}
