package reassemble

import (
	"bytes"
	"cmp"
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"
)

// Archive builds and ingests objects in a store with a registry's ops and analyzers.
//
// Work that writes (Ingest, Rescan, Pack, GC, the alias steps) may run on one Archive from
// several goroutines at once, each with a batch of its own (Store BatchScope), if the store
// has them (ScopedBatcher): one's failure rolls back none of the others' writes. Inside such
// work its Archive is a handle on the same archive whose store is the work's batch; goroutines
// the work starts share it, so they share its batch, and its pins (pins.go) are its own.
//
// Where batches meet, each sees what the others have committed, never what they have not: a
// Rescan lists the blobs committed when it starts, so an object an Ingest is storing is its
// own until a commit (every second, or its end), and a rescan then offers it to the analyzers
// like any other. An Ingest that finds a blob stored keeps going on it, whether or not a
// Rescan beside it has replaced the blob with a recipe the rescan checked builds the same
// bytes: before that commit the blob is read, after it the object is built, and both give
// the same bytes. A rescan and an ingest storing the same object each store it, one
// ignoring the other's identical row.
type Archive struct {
	*archive
	store Store // the store, or the batch of the work this handle is for
	work  *work // the work this handle is for, with its own pins (pins.go); nil for the archive's own
}

// archive is what an Archive and the handles it makes for work share.
type archive struct {
	root          Store    // the store itself, for what must not be in any work's batch
	id            HashAlgo // the store's
	reg           *Registry
	maxDepth      int
	keepBlobs     bool
	rebuildAll    bool
	tool          string
	now           func() time.Time
	logf          func(format string, args ...any) // log's Info, formatted
	migrated      sync.Once                        // migrateFingerprints
	log           *slog.Logger
	observer      func(Event)  // WithObserver
	progressMin   int64        // WithProgressMin
	progressEvery atomic.Int64 // WithProgressEvery, in nanoseconds
	tasks         tasks        // work in flight, for Tasks and Status
	kept          keptBuilds
	looks         lookCache // planning's lookups, kept between plans

	ingestAliases bool
	ingestProofs  bool

	pins     pins   // what GC must keep for this archive's work in progress (pins.go)
	cache    lru    // kept between range reads (WithRangeCache)
	overlays lru    // overlayOf's and askParts'
	builds   builds // built for random reads (WithBuildCache)
	copies   copies // WithCopies
	settled  rescanSettled
	// partsAsked are the joined files whose parts freeJoined tried to let go of.
	partsAsked sync.Map
	// planSlots bounds the plans looking up in the store at once (planLookups).
	planSlots chan struct{}

	// held are ingested children's spooled bytes, kept until their parent's proposal is
	// verified: building a child again from the recipe just verified for it repeats the
	// costliest work of ingest (a preflate rebuild, for a deflate stream).
	opsNoted sync.Map // ops noted in the store by this archive (putRecipe)
	// Provisional recipes (provisional.go): target to recipe ID, loaded once; the bytes
	// kept for them, and the most that may be.
	provMu    sync.Mutex
	prov      map[Hash]Hash
	objLocks  objLocks            // holdSource against settle
	provRuns  map[Hash][][2]int64 // by recipe, groups proven by ranges, loaded as they are added to
	provHeld  atomic.Int64
	proofHold atomic.Int64
	freeMu    sync.Mutex // lockFrees
	heldMu    sync.Mutex
	held      map[Hash]*holding
	heldGen   atomic.Uint64 // changes with held: plans made with held bytes are cached under it

	// slots bounds the children ingested on goroutines of their own (Emitter.ChildAsync); one
	// still without a slot when it is waited for is ingested by the waiter, so nesting never
	// deadlocks.
	slots chan struct{}
	jobs  int // WithConcurrency's

	wideHash atomic.Int64 // WithWideHash's

	// deltaMem holds delta searches to deltaBudget bytes of memory at once.
	deltaMem    *memBudget
	deltaBudget int64
	// passMem is WithPassMemory's, of passBudget bytes.
	passMem    *memBudget
	passBudget int64
	probeMin   int64 // WithDeltaProbe's
	packMu     sync.Mutex
	packSet    packSettings // under packMu
	// gate admits alias work onto idle cores, shared by every ingest's alias pool alive.
	gateMu               sync.Mutex
	gate                 *idleGate
	gateUsers, ingesting int
	finishing            int           // FinishFirst
	takes                chan struct{} // idleTakes
	late                 atomic.Int32  // CheckedAt's checks under way
	lateEnd              atomic.Int64  // when one last ended
	aliasPinned          atomic.Int64  // bytes of scratch copies pinned for alias workers, and by holdSpan
	// deltaHeld is what searches hold of deltaMem now; deltaPeak the most since Pack began.
	deltaHeld, deltaPeak atomic.Int64
	// notes counts Remember calls, so an ingest knows to retry what it left opaque.
	notes    atomic.Int64
	synth    synthetics
	aliasPin atomic.Int64 // WithAliasPin
	effort   Effort
}

type Option func(*Archive)

// WithMaxDepth limits how deeply ingest nests (default 16).
func WithMaxDepth(n int) Option { return func(a *Archive) { a.maxDepth = n } }

// WithKeepBlobs keeps an ingested object's bytes even when a recipe for it verifies.
func WithKeepBlobs(keep bool) Option { return func(a *Archive) { a.keepBlobs = keep } }

// WithRebuildAll verifies every recipe by building it: those Ingest can prove are otherwise
// proven from the bytes they were made from.
func WithRebuildAll(on bool) Option { return func(a *Archive) { a.rebuildAll = on } }

// WithTool names the program writing recipes, for their provenance.
func WithTool(tool string) Option { return func(a *Archive) { a.tool = tool } }

// WithClock sets the time recorded in recipes' provenance.
func WithClock(now func() time.Time) Option { return func(a *Archive) { a.now = now } }

func New(store Store, reg *Registry, opts ...Option) *Archive {
	a := &Archive{store: store, archive: &archive{root: store, id: store.Identity(), reg: reg, maxDepth: 16, now: time.Now,
		planSlots: make(chan struct{}, planLookups), overlays: lru{max: maxOverlays}}}
	if cs, ok := store.(CopyStore); ok {
		a.copies.CopyState = cs.CopyState()
	} else {
		a.copies.CopyState = new(CopyState)
	}
	a.copies.cleared.Store(a.copies.spoiled.Load())
	a.pins = pins{owner: newPinOwner(), linger: DefaultPinLinger, readers: map[Hash]*reader{}}
	WithLogger(discardLog)(a)
	WithConcurrency(runtime.GOMAXPROCS(0))(a)
	WithWideHash(DefaultWideHash)(a)
	WithAliasPin(DefaultAliasPin)(a)
	WithProgressMin(DefaultProgressMin)(a)
	WithProgressEvery(DefaultProgressEvery)(a)
	WithPlanCache(DefaultPlanCache)(a)
	WithDeltaMemory(4 << 30)(a)
	WithPassMemory(DefaultPassMemory)(a)
	WithDeltaProbe(256 << 20)(a)
	WithDeltaChunks(DefaultChunkMin)(a)
	WithDeltaMin(DefaultDeltaMin)(a)
	WithAnchorCut(DefaultAnchorCut)(a)
	WithAnchorMin(DefaultAnchorMin)(a)
	WithProofHold(DefaultProofHold)(a)
	WithRangeCache(DefaultRangeCache)(a)
	WithBuildCache(DefaultBuildCache)(a)
	WithIngestProofs(true)(a)
	WithRetainer(DefaultRetainer)(a)
	WithCopies(-1)(a)
	WithCopiesMinFree(DefaultCopiesMinFree)(a)
	for _, o := range opts {
		o(a)
	}
	return a
}

// WithConcurrency sets how many objects an ingest works on at once (default GOMAXPROCS): an
// analyzer's ChildAsync children run alongside it up to that many. 1 ingests one at a time.
// A deflate stream holds a frame of it in memory at a time (preflate.ChunkPlain).
func WithConcurrency(n int) Option {
	return func(a *Archive) { a.slots, a.jobs = make(chan struct{}, max(n-1, 0)), max(n, 1) }
}

// WithEffort sets how far ingest and rescan decompose (EffortFull by default).
func WithEffort(e Effort) Option { return func(a *Archive) { a.effort = e } }

// WithWideHash hashes objects of n bytes and more across cores, and the rest one core each;
// n <= 0 hashes every object on one core. Where the crossover lies depends on the machine
// and what else it runs: reassemble benchmark wide-hash measures it.
func WithWideHash(n int64) Option { return func(a *Archive) { a.SetWideHash(n) } }

// SetWideHash changes WithWideHash's size while the archive is in use, for objects not yet
// begun.
func (a *Archive) SetWideHash(n int64) { a.wideHash.Store(n) }

func (a *Archive) Store() Store        { return a.store }
func (a *Archive) Registry() *Registry { return a.reg }

// diskSpeed is the assumed cost of reading a stored blob, until reads are measured.
const diskSpeed = 1e9

// node is one object in a build plan: its bytes are read from a blob, or built by a recipe.
type node struct {
	hash    Hash
	size    int64
	blob    bool
	copy    bool              // a copy's, beside a recipe (copies.go)
	trash   bool              // in trash, beside what builds it (spare.go)
	held    *io.SectionReader // bytes in memory
	holding *holding          // bytes an ingest in progress already has
	recipe  *Recipe
	rid     *recipeID // recipe's, computed once, shared by copies of the node
	op      Op
	inputs  []*node // nil where the recipe's input is inline
	cost    float64 // estimated seconds
	// provisional: built through a provisional recipe, compared as it goes with the bytes
	// kept for it, which a mismatch serves instead (execProvisional); ranges and random
	// reads take those bytes
	provisional bool
	lazy        *lazyNode // chosen by a lazyPlan: inputs are had by input
	fixed       bool      // built only by this recipe, which the build is to prove
	replans     int       // planner.replans
}

// UnbuildableError says why no option for an object could be used.
type UnbuildableError struct {
	Hash    Hash
	Reasons []string
}

func (e *UnbuildableError) Error() string {
	return fmt.Sprintf("reassemble: %s cannot be built: %s", e.Hash, strings.Join(e.Reasons, "; "))
}

type planner struct {
	a    *Archive
	memo map[Hash]*node
	path map[Hash]bool
	// without is a blob to plan as if it were deleted, to check a deletion leaves its
	// object buildable.
	without *Hash
	// noHeld plans without bytes an ingest holds, which it may discard while a build reads
	// them: for alias workers, which outlive the proposals they are held for.
	noHeld bool
	// gone are blobs to plan as if deleted, and replans how many a build had found gone by
	// then (Archive.replan).
	gone    map[Hash]bool
	replans int
	// looked holds what a PlanLookup store returned, for every object planning will visit.
	looked  map[Hash]looked
	task    *Task // counts objects looked up, if set
	ctx     context.Context
	looks   *lookCache // the archive's, or its work's
	epoch   uint64     // looks', when the plan began
	heldGen uint64     // the archive's held bytes' and copies', then
	copies  bool       // copies may be read
	spare   bool       // so may copies and trash, of what the store builds (spareNode)
	cached  bool       // whether looks serves this plan
	begun   bool
}

// begin reads the generations a plan is made at, once.
func (p *planner) begin() {
	if !p.begun {
		p.begun = true
		p.heldGen = p.a.heldGen.Load() + p.a.copies.gen.Load() // before the store's: a plan cached is never newer than its key
		p.looks = &p.a.looks
		if p.a.uncommitted() { // seen by this work alone
			if p.a.work == nil {
				return
			}
			p.looks = &p.a.work.looks
			p.looks.setMax(p.a.looks.max / 8)
		}
		p.epoch, p.cached = p.looks.start(p.a.store)
	}
}

// uncommitted is whether the store's answers may hold writes not committed.
func (a *Archive) uncommitted() bool {
	c, ok := a.store.(PlanChanger)
	return ok && c.Uncommitted()
}

// ask looks hs up in the store, at most lookAheadBatch of them, and keeps the answers.
func (p *planner) ask(pl PlanLookup, hs []Hash) ([]looked, error) {
	sizes, recipes, err := pl.LookupForPlan(hs)
	if err != nil {
		return nil, err
	}
	// Asked again after: a batch may have begun to write since the plan did, and its rows be
	// among the answers.
	keep := p.cached && (p.looks != &p.a.looks || !p.a.uncommitted())
	out := make([]looked, len(hs))
	for i, x := range hs {
		l := looked{size: -1, recipes: recipes[x]}
		if n, ok := sizes[x]; ok {
			l.size = n
		}
		out[i] = l
		p.looks.put(p.epoch, keep, x, l)
	}
	return out, nil
}

// plansCached is whether whole plans are kept and reused: not for a plan as if a blob were
// deleted, or without held bytes, which answer other questions.
func (p *planner) plansCached() bool {
	return p.cached && p.without == nil && !p.noHeld && p.gone == nil
}

// looked is an object's blob size (-1 if not a blob) and recipes.
type looked struct {
	size    int64
	recipes []*Recipe
}

// lookAhead fetches, a level of the recipe graph at a time, the blob sizes and recipes of
// every object planning h will visit: plan tries every recipe of every object it reaches.
// What the archive's cache holds is not fetched again.
func (p *planner) lookAhead(pl PlanLookup, h Hash) error {
	if p.looked == nil {
		p.looked = map[Hash]looked{}
	}
	p.begin()
	// A few plans look up at once, so that they finish and fill the cache for the others:
	// 40 at once shared the store's 9 connections, each crawling.
	if p.a.planSlots != nil {
		select {
		case p.a.planSlots <- struct{}{}:
		case <-p.ctx.Done():
			return context.Cause(p.ctx)
		}
		defer func() { <-p.a.planSlots }()
	}
	level := []Hash{h}
	for len(level) > 0 {
		var next []Hash
		children := func(l looked) {
			for _, r := range l.recipes {
				for _, in := range r.Inputs {
					if in.Ref != nil {
						next = append(next, in.Ref.ID)
					}
				}
			}
		}
		var ask []Hash
		for _, x := range level {
			if l, ok := p.looks.get(p.cached, x); ok {
				p.looked[x] = l
				p.task.Add(1)
				children(l)
			} else {
				ask = append(ask, x)
			}
		}
		for len(ask) > 0 {
			if err := context.Cause(p.ctx); err != nil {
				return err
			}
			k := min(len(ask), lookAheadBatch)
			found, err := p.ask(pl, ask[:k])
			if err != nil {
				return err
			}
			for i, x := range ask[:k] {
				p.looked[x] = found[i]
				children(found[i])
			}
			p.task.Add(int64(k))
			ask = ask[k:]
		}
		level = level[:0]
		seen := map[Hash]bool{}
		for _, x := range next {
			if _, ok := p.looked[x]; !ok && !seen[x] {
				seen[x] = true
				level = append(level, x)
			}
		}
	}
	return nil
}

// lookCache keeps planning's lookups from one plan to the next, least recently used dropped
// past max bytes: a range of a tar of 87,000 objects otherwise planned for 1 s before
// building a byte. As the store's generation moves, what changed goes, if the store can say
// (PlanChanger), else everything: a pack commits several times a second, for hours. Its
// entries are the store's answers, so a plan made from them is the plan a fresh lookup would
// give, but that a cached plan (plans) may miss a cheaper way that has come since.
type lookCache struct {
	mu    sync.Mutex
	max   int64 // WithPlanCache's
	gen   Generation
	valid bool
	// epoch counts gen's moves. A plan is made over a while: what it looked up at an epoch is
	// put only if not changed since, by changed (each object's last), or by floor for all.
	epoch   uint64
	floor   uint64
	changed map[Hash]uint64
	m       map[Hash]*list.Element // of *lookEntry
	lru     list.List
	bytes   int64
	// plans are objects' own plans (planned from nothing, not beneath another), made with held
	// bytes at plansHeld: a node is immutable once planned, so concurrent builds share them.
	// Counted in bytes, a node a few hundred.
	plans      map[planKey]*cachedPlan
	plansHeld  uint64
	plansBytes int64
}

type lookEntry struct {
	h     Hash
	l     looked
	bytes int64
}

// planKey is an object, and what its plan may read (planner).
type planKey struct {
	h             Hash
	copies, spare bool
}

func (p *planner) key(h Hash) planKey { return planKey{h, p.copies, p.spare} }

type cachedPlan struct {
	n     *node
	of    map[Hash]struct{} // every object in it
	bytes int64
}

// DefaultPlanCache is WithPlanCache's default.
const DefaultPlanCache = 256 << 20

// maxChanged bounds lookCache.changed.
const maxChanged = 1 << 16

// WithPlanCache bounds the memory the archive keeps planning's lookups in (DefaultPlanCache;
// 0: none kept), for stores that report their generation (Generationer).
func WithPlanCache(bytes int64) Option { return func(a *Archive) { a.looks.max = bytes } }

func (c *lookCache) setMax(n int64) {
	c.mu.Lock()
	c.max = n
	c.mu.Unlock()
}

// start reads the store's generation for a plan, dropping from the cache what has changed.
// ok is false if nothing is to be cached or read from it.
func (c *lookCache) start(st Store) (epoch uint64, ok bool) {
	g, isGen := st.(Generationer)
	c.mu.Lock()
	off := c.max <= 0
	c.mu.Unlock()
	if !isGen || off {
		return 0, false
	}
	gen, err := g.Generation()
	if err != nil {
		return 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.valid && c.gen == gen {
		return c.epoch, true
	}
	if pc, ok := st.(PlanChanger); ok && c.valid {
		if hs, ok := pc.PlanChanges(c.gen, gen); ok {
			c.gen = gen
			c.epoch++
			c.drop(hs)
			return c.epoch, true
		}
		if _, ok := pc.PlanChanges(gen, c.gen); ok { // read before another plan moved the cache on
			return c.epoch, true
		}
	}
	c.epoch++
	c.gen, c.valid, c.m, c.bytes = gen, true, map[Hash]*list.Element{}, 0
	c.floor, c.changed = c.epoch, nil
	c.lru.Init()
	c.plans, c.plansBytes = nil, 0
	return c.epoch, true
}

// drop removes hs, changed at c.epoch, and the plans they are in; c.mu is held.
func (c *lookCache) drop(hs []Hash) {
	if len(c.changed)+len(hs) > maxChanged {
		c.floor, c.changed = c.epoch, nil
	}
	if c.changed == nil {
		c.changed = map[Hash]uint64{}
	}
	for _, h := range hs {
		c.changed[h] = c.epoch
		if e, ok := c.m[h]; ok {
			c.bytes -= c.lru.Remove(e).(*lookEntry).bytes
			delete(c.m, h)
		}
		for top, p := range c.plans {
			if _, ok := p.of[h]; ok {
				delete(c.plans, top)
				c.plansBytes -= p.bytes
				c.bytes -= p.bytes
			}
		}
	}
}

// since is whether h may have changed after epoch; c.mu is held.
func (c *lookCache) since(epoch uint64, h Hash) bool { return epoch < c.floor || c.changed[h] > epoch }

func (c *lookCache) dropPlans() {
	c.bytes -= c.plansBytes
	c.plans, c.plansBytes = nil, 0
}

// plan is k's cached plan, made with held bytes, and copies if it reads those, at held.
func (c *lookCache) plan(held uint64, k planKey) (*node, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.valid || c.plansHeld != held {
		return nil, false
	}
	if p, ok := c.plans[k]; ok {
		return p.n, true
	}
	return nil, false
}

func (c *lookCache) putPlan(epoch, held uint64, key planKey, n *node) {
	of := map[Hash]struct{}{}
	k := int64(0)
	countNodes(n, map[*node]bool{}, of, &k)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.valid {
		return
	}
	for h := range of {
		if c.since(epoch, h) {
			return
		}
	}
	if c.plansHeld != held {
		c.dropPlans()
		c.plansHeld = held
	}
	if c.plans == nil {
		c.plans = map[planKey]*cachedPlan{}
	}
	if _, dup := c.plans[key]; dup {
		return
	}
	if c.bytes+k > c.max {
		c.dropPlans() // lookups, which plans are made from, are worth more
		return
	}
	c.plans[key] = &cachedPlan{n, of, k}
	c.plansBytes += k
	c.bytes += k
}

func (c *lookCache) get(ok bool, h Hash) (looked, bool) {
	if !ok {
		return looked{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, hit := c.m[h]
	if !hit {
		return looked{}, false
	}
	c.lru.MoveToFront(e)
	return e.Value.(*lookEntry).l, true
}

// put keeps what a plan begun at epoch looked up, unless it has changed since.
func (c *lookCache) put(epoch uint64, ok bool, h Hash, l looked) {
	if !ok {
		return
	}
	n := int64(96)
	for _, r := range l.recipes {
		n += recipeBytes(r)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.valid || c.since(epoch, h) || n > c.max {
		return
	}
	if e, dup := c.m[h]; dup {
		c.lru.MoveToFront(e)
		return
	}
	c.m[h] = c.lru.PushFront(&lookEntry{h, l, n})
	c.bytes += n
	for c.bytes > c.max && c.lru.Len() > 0 {
		old := c.lru.Remove(c.lru.Back()).(*lookEntry)
		delete(c.m, old.h)
		c.bytes -= old.bytes
	}
}

// recipeBytes is about what r takes in memory.
func recipeBytes(r *Recipe) int64 {
	n := 256 + int64(len(r.Op)+len(r.Params)) + 96*int64(len(r.Inputs))
	for _, in := range r.Inputs {
		n += int64(len(in.Data))
	}
	return n
}

// countNodes adds what n's tree holds of nodes, each once, to k, and their objects to of.
func countNodes(n *node, seen map[*node]bool, of map[Hash]struct{}, k *int64) {
	if n == nil || seen[n] {
		return
	}
	seen[n] = true
	of[n.hash] = struct{}{}
	*k += 224 + 8*int64(len(n.inputs))
	for _, c := range n.inputs {
		countNodes(c, seen, of, k)
	}
}

// Preload plans each of hs, keeping their lookups in the archive's cache (WithPlanCache) for
// the opens and ranges after it, until the store changes: so that a server's first request
// does not plan from the store. Without a cache, or with a store that does not report its
// generation, it only checks they can be built.
func (a *Archive) Preload(ctx context.Context, hs ...Hash) error {
	p := a.plannerFor(reading(ctx))
	for _, h := range hs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := p.plan(h); err != nil {
			return err
		}
	}
	return nil
}

// lookAheadBatch bounds one LookupForPlan, under SQLite's limit on a statement's variables.
const lookAheadBatch = 1000

// lookup is h's blob size and recipes, from lookAhead's results if the store answers in batches.
func (p *planner) lookup(h Hash) (size int64, recipes []*Recipe, err error) {
	if pl, ok := p.a.store.(PlanLookup); ok {
		if _, ok := p.looked[h]; !ok {
			if err := p.lookAhead(pl, h); err != nil {
				return 0, nil, err
			}
		}
		l := p.looked[h]
		return l.size, l.recipes, nil
	}
	p.task.Add(1)
	size, err = p.a.store.BlobSize(h)
	if errors.Is(err, ErrNotFound) {
		size, err = -1, nil
	}
	if err != nil {
		return 0, nil, err
	}
	recipes, err = p.a.store.Recipes(h)
	return size, recipes, err
}

func (a *Archive) planner() *planner { return a.plannerFor(context.Background()) }

// plannerFor is a planner that stops looking up in the store once ctx ends.
func (a *Archive) plannerFor(ctx context.Context) *planner {
	return &planner{a: a, ctx: ctx, copies: isReading(ctx), memo: map[Hash]*node{}, path: map[Hash]bool{}}
}

func (a *Archive) planWhole(ctx context.Context, h Hash) (*node, error) {
	return a.plannerFor(ctx).plan(h)
}

// planLookups is how many plans look up in the store at once (planner.lookAhead).
const planLookups = 4

// planFor plans h under a task of ctx's, "plan", counting the objects looked up.
func (a *Archive) planFor(ctx context.Context, h Hash) (*node, error) {
	_, t := a.countTask(ctx, "plan", h.String(), "objects", 0)
	defer t.End()
	p := a.plannerFor(ctx)
	p.task = t
	return p.plan(h)
}

// plan picks the cheapest way to build h. Recipes can form cycles (a container built from
// its contents, the contents unpacked from it), so options leading back to an object on the
// current path are skipped. A plan found is acyclic wherever it is reused, so it is memoized;
// a failure may be due to the path, so it is not.
func (p *planner) plan(h Hash) (*node, error) {
	if n, ok := p.memo[h]; ok {
		return n, nil
	}
	p.begin()
	// Only plans made from nothing are kept or reused: beneath others, options leading back to
	// them are skipped, so a plan made there may differ from h's own, and h's own reused there
	// may lead back to them.
	top := len(p.path) == 0 && p.plansCached()
	if top {
		if n, ok := p.looks.plan(p.heldGen, p.key(h)); ok {
			p.memo[h] = n
			return n, nil
		}
	}
	if p.path[h] {
		return nil, &UnbuildableError{h, []string{"cycle"}}
	}
	p.path[h] = true
	defer delete(p.path, h)

	size, recipes, err := p.lookup(h)
	if err != nil {
		return nil, err
	}
	stored := size >= 0
	if p.gone[h] {
		size = -1
	}
	// Read through its provisional recipe, which a full read proves, while its bytes are kept.
	if size >= 0 && (p.without == nil || *p.without != h) {
		for _, r := range recipes {
			if !p.a.isProvisional(r, true) {
				continue
			}
			if n, err := p.planRecipe(r); err == nil {
				n.provisional = true
				p.memo[h] = n // not in the archive's cache: it changes once settled
				return n, nil
			}
		}
	}
	var best *node
	var reasons []string
	if p.without != nil && *p.without == h {
		// planned as if deleted
	} else if hd := p.a.heldBytes(h); hd != nil && !p.noHeld {
		best = &node{hash: h, size: hd.size, holding: hd, cost: float64(hd.size) / diskSpeed}
		recipes = nil // what they build from may be hundreds of thousands of objects to look up
	} else if size >= 0 {
		best = &node{hash: h, size: size, blob: true, cost: float64(size) / diskSpeed, replans: p.replans}
	} else if n := p.copyNode(h); n != nil && len(recipes) > 0 {
		best = n
	}
	for _, r := range recipes {
		if p.a.isProvisional(r, stored) {
			reasons = append(reasons, r.Op+": provisional")
			continue
		}
		n, err := p.planRecipe(r)
		if err != nil {
			reasons = append(reasons, err.Error())
			continue
		}
		if best == nil || rangedSince(n, best) || n.cost < best.cost && !rangedSince(best, n) {
			best = n
		}
	}
	if best == nil {
		if len(recipes) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, h)
		}
		return nil, &UnbuildableError{h, reasons}
	}
	if p.spare {
		if n := p.spareNode(best); n != nil {
			best = n
		}
	}
	p.memo[h] = best
	if top {
		p.looks.putPlan(p.epoch, p.heldGen, p.key(h), best)
	}
	return best, nil
}

// rangedSince is whether n's op is a later version of o's that builds ranges, which o's does not:
// how long the whole takes is then no reason for the older.
func rangedSince(n, o *node) bool {
	if n.recipe == nil || o.recipe == nil || n.op == nil || o.op == nil {
		return false
	}
	_, now := n.op.(Ranged)
	_, before := o.op.(Ranged)
	x, y := n.op.ID(), o.op.ID()
	return now && !before && x.Name == y.Name && x.Version > y.Version
}

// copyNode is h read from its copy, nil if it has none or p is not to read it.
func (p *planner) copyNode(h Hash) *node {
	if !p.copies || p.gone[h] {
		return nil
	}
	size, ok := p.a.copyOf(h)
	if !ok {
		return nil
	}
	return &node{hash: h, size: size, copy: true, cost: float64(size) / diskSpeed, replans: p.replans}
}

// checkOp is r's op, r checked by it.
func (a *Archive) checkOp(r *Recipe) (Op, error) {
	id, err := r.OpID()
	if err != nil {
		return nil, err
	}
	op, ok := a.reg.Op(id)
	if !ok {
		return nil, fmt.Errorf("op %s is not registered", id)
	}
	sizes := make([]int64, len(r.Inputs))
	for i, in := range r.Inputs {
		sizes[i] = in.Size()
	}
	if err := op.Check(r.Params, sizes, r.Target.Size); err != nil {
		return nil, fmt.Errorf("%s: %w", id, err)
	}
	return op, nil
}

func (p *planner) planRecipe(r *Recipe) (*node, error) {
	op, err := p.a.checkOp(r)
	if err != nil {
		return nil, err
	}
	id := r.Op
	n := &node{hash: r.Target.ID, size: r.Target.Size, recipe: r, rid: &recipeID{}, op: op, inputs: make([]*node, len(r.Inputs)),
		cost: op.Estimate().Seconds(r.Target.Size), replans: p.replans}
	for i, in := range r.Inputs {
		if in.Ref == nil {
			continue
		}
		c, err := p.plan(in.Ref.ID)
		if err != nil {
			return nil, fmt.Errorf("%s input %d: %w", id, i, err)
		}
		if c.size != in.Ref.Size {
			return nil, fmt.Errorf("%s input %d: %s is %d bytes, recipe says %d", id, i, in.Ref.ID, c.size, in.Ref.Size)
		}
		n.inputs[i] = c
		n.cost += c.cost
	}
	return n, nil
}

// isHeld is whether n's bytes are at hand, not in a blob.
func (n *node) isHeld() bool { return n.held != nil || n.holding != nil || n.copy || n.trash }

// PlanStep is one object of a build plan (Plan).
type PlanStep struct {
	ID   Hash
	Size int64
	// Source is how it is had: "blob", "copy" or "held" (read as stored, from a copy kept
	// beside its recipe, or as an ingest holds it),
	// "recipe" (built by Recipe from Inputs), or "provisional" (built so, checked against
	// bytes kept until a full read proves it).
	Source string
	Recipe *Recipe
	Cost   float64     // estimated seconds to build, its inputs' included
	Inputs []*PlanStep // as Recipe's inputs, nil where one is inline; shared where the plan reuses one
}

// Plan is how Build would build h now: the recipe chosen for each object, by estimated cost,
// down to what is stored.
func (a *Archive) Plan(h Hash) (*PlanStep, error) {
	n, err := a.plannerFor(reading(context.Background())).plan(h)
	if err != nil {
		return nil, err
	}
	steps := map[*node]*PlanStep{}
	var step func(n *node) *PlanStep
	step = func(n *node) *PlanStep {
		if s, ok := steps[n]; ok {
			return s
		}
		s := &PlanStep{ID: n.hash, Size: n.size, Recipe: n.recipe, Cost: n.cost}
		steps[n] = s
		switch {
		case n.provisional:
			s.Source = "provisional"
		case n.blob:
			s.Source = "blob"
		case n.copy:
			s.Source = "copy"
		case n.isHeld():
			s.Source = "held"
		default:
			s.Source = "recipe"
		}
		if n.recipe != nil {
			s.Inputs = make([]*PlanStep, len(n.inputs))
			for i, c := range n.inputs {
				if c != nil {
					s.Inputs[i] = step(c)
				}
			}
		}
		return s
	}
	return step(n), nil
}

// Build writes object h to w, verifying what it built against h, the identity hash.
// On a mismatch w has already received bytes, and Build returns an error.
func (a *Archive) Build(ctx context.Context, h Hash, w io.Writer) error {
	ctx = reading(ctx)
	release, err := a.pinRead(h)
	if err != nil {
		return err
	}
	defer release()
	n, err := a.planBuild(ctx, h)
	if err != nil {
		return err
	}
	p, ctx := a.startStream(ctx, "build", h.String(), n.size, nil)
	p.arm()
	defer p.stop()
	out, end := a.copying(ctx, n, &progressWriter{w: w, p: p})
	_, err = a.runPlanned(ctx, n, out)
	end(err)
	if err != nil {
		a.checkCopies(ctx, n)
	}
	return err
}

// BuildRecipe builds r, which need not be stored, to w and returns the digests of what it
// wrote. It does not compare them with r's target; the caller decides what a match means.
func (a *Archive) BuildRecipe(ctx context.Context, r *Recipe, w io.Writer) (Digests, error) {
	if err := r.Validate(); err != nil {
		return Digests{}, err
	}
	n, err := a.plannerFor(ctx).planRecipe(r)
	if err != nil {
		return Digests{}, err
	}
	return a.exec(ctx, n, w, digestID)
}

// Open streams object h, verified as Build verifies it: a mismatch is a read error.
func (a *Archive) Open(ctx context.Context, h Hash) (io.ReadCloser, int64, error) {
	ctx = reading(ctx)
	release, err := a.pinRead(h)
	if err != nil {
		return nil, 0, err
	}
	n, err := a.planBuild(ctx, h)
	if err != nil {
		release()
		return nil, 0, err
	}
	// Opened again, it is built whole and what was read already skipped: the identity
	// check at its end covers every byte.
	reopen := func(off int64, _ error) (io.ReadCloser, error) {
		n, err := a.plannerFor(ctx).plan(h)
		if err != nil {
			return nil, err
		}
		r := a.pipe(ctx, n)
		if _, err := io.CopyN(io.Discard, r, off); err != nil {
			r.Close()
			return nil, err
		}
		return r, nil
	}
	r := &resuming{open: reopen, r: a.pipe(ctx, n), end: n.size, dg: a.newDigester(-1)}
	r.check = func(d Digests) error { return built(n, d) }
	r.failed = func() { a.checkCopies(ctx, n) }
	return &releasing{r, release}, n.size, nil
}

// resuming reads [off, end) of an object through open, and opens it again from where it
// stopped when a read fails for want of something it planned to read: pack, compact and
// GC's pruning delete a blob or a recipe once another recipe builds the same object, and a
// plan made before then still names it. So does one planned lazily whose choice failed.
type resuming struct {
	open     func(off int64, failed error) (io.ReadCloser, error)
	r        io.ReadCloser
	off, end int64
	resumed  int
	gone     error // the first read that found a planned blob gone: why, if nothing builds without it

	// Of a whole read: check has the digests of all it served, as its last bytes are, and failed
	// is called once it fails.
	dg     *Digester
	check  func(Digests) error
	failed func()
}

// maxResumes bounds the reopenings of one reader: a store missing what it says it has fails
// the same way each time.
const maxResumes = 3

func (r *resuming) Read(p []byte) (int, error) {
	n, err := r.read(p)
	if r.dg == nil {
		return n, err
	}
	r.dg.Write(p[:n])
	if r.off >= r.end && (err == nil || err == io.EOF) {
		if cerr := r.check(r.dg.Sum()); cerr != nil {
			err = cerr
		}
	}
	if r.off >= r.end || err != nil {
		r.dg = nil
		if err != nil && err != io.EOF {
			r.failed()
			r.r.Close()
			r.r, r.resumed = io.NopCloser(&failing{err}), maxResumes
		}
	}
	return n, err
}

func (r *resuming) read(p []byte) (int, error) {
	for {
		n, err := r.r.Read(p)
		r.off += int64(n)
		if err == nil || err == io.EOF || !errors.Is(err, ErrNotFound) && !isLazy(err) || r.off >= r.end || r.resumed >= maxResumes {
			return n, err
		}
		if g := (*goneError)(nil); r.gone == nil && errors.As(err, &g) {
			r.gone = err
		}
		r.resumed++
		r.r.Close()
		next, oerr := r.open(r.off, err)
		if oerr != nil {
			if r.gone != nil {
				oerr = r.gone
			}
			r.r = io.NopCloser(&failing{oerr})
			return n, oerr
		}
		r.r = next
		if n > 0 {
			return n, nil
		}
	}
}

func (r *resuming) Close() error { return r.r.Close() }

type failing struct{ err error }

func (f *failing) Read([]byte) (int, error) { return 0, f.err }

// releasing is a reader that releases its object's read pin when closed.
type releasing struct {
	io.ReadCloser
	release func()
}

func (r *releasing) Close() error {
	defer r.release()
	return r.ReadCloser.Close()
}

// OpenRange returns a reader of [off, off+n) of object h, building only what the range
// needs: an op that is Ranged builds the range itself, and anything else falls back to
// building the object from its start and discarding the prefix, as Open does. n is clamped
// to the object's end; a range at or past the end gives an empty reader. Negative bounds
// are an error.
//
// What it serves is checked, in groups of 256 KiB (chunktree), against the object's range
// table, recorded when its bytes were first hashed; in a BLAKE3 store the table is itself
// checked against the identity hash. A group that fails is a read error, and none of its
// bytes are served. The range is built out to whole groups, so it costs up to two groups
// more than it serves; an object of one group is built whole and checked against its
// identity hash. An object without a table (stored before tables were recorded, until
// Verify gives it one) is built whole once, and checked, to take it.
func (a *Archive) OpenRange(ctx context.Context, h Hash, off, n int64) (io.ReadCloser, error) {
	ctx = reading(ctx)
	if off < 0 || n < 0 {
		return nil, fmt.Errorf("reassemble: %s: negative range [%d, +%d)", h, off, n)
	}
	release, err := a.pinRead(h)
	if err != nil {
		return nil, err
	}
	node, err := a.planRange(ctx, h)
	if err != nil {
		release()
		return nil, err
	}
	if off >= node.size || n == 0 {
		release()
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	end := off + min(n, node.size-off)
	r, err := a.checkRange(ctx, node, off, end-off)
	if err != nil {
		release()
		return nil, err
	}
	whole := false // what was chosen lazily failed: planned to its end from here
	reopen := func(off int64, failed error) (io.ReadCloser, error) {
		plan := a.planRange
		if whole = whole || isLazy(failed); whole {
			plan = a.planWhole
		}
		node, err := plan(ctx, h)
		if err != nil {
			return nil, err
		}
		return a.checkRange(ctx, node, off, end-off)
	}
	return &releasing{&resuming{open: reopen, r: r, off: off, end: end}, release}, nil
}

// openRange is OpenRange for a node a planner has picked, unchecked: what an op reads of
// its inputs, the output's own check covering it.
func (a *Archive) openRange(ctx context.Context, node *node, off, n int64) (io.ReadCloser, error) {
	if off < 0 || n < 0 {
		return nil, fmt.Errorf("reassemble: %s: negative range [%d, +%d)", node.hash, off, n)
	}
	if off >= node.size {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	n = min(n, node.size-off)
	if n == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if node.provisional && coversGroup(node.size, off, n) {
		if r, ok, err := a.provingRange(ctx, node, off, n); ok || err != nil {
			return r, err
		}
	}
	if node.blob || node.isHeld() || node.provisional {
		b, err := a.openStored(ctx, node)
		if err != nil {
			if m := a.replan(ctx, node, err); m != nil {
				return a.openRange(ctx, m, off, n)
			}
			return nil, err
		}
		return &sectionCloser{io.NewSectionReader(b, off, n), b.Close}, nil
	}
	return a.pipeRange(ctx, node, off, n), nil
}

// pipeRange builds [off, off+n) of n in a goroutine, for reading as it is written.
func (a *Archive) pipeRange(ctx context.Context, node *node, off, n int64) *pipeReader {
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		pw.CloseWithError(a.retrying(ctx, node, off, n, pw, false, func(ctx context.Context, w io.Writer) error { return a.buildRange(ctx, node, off, n, w) }))
	}()
	return &pipeReader{pr, done}
}

// buildRange writes [off, off+n) of node's bytes to w.
func (a *Archive) buildRange(ctx context.Context, node *node, off, n int64, w io.Writer) error {
	ctx = withAheadGroup(ctx)
	if node.recipe == nil {
		// Only a blob or held node has no recipe, and openRange serves those from storage;
		// a recipe-less node here means the planner broke that invariant.
		return fmt.Errorf("reassemble: %s: no recipe to build a range from", node.hash)
	}
	ctx, t := a.buildTask(ctx, node, n) // of the range's bytes, as runInner's is of an input's
	if t != nil {
		defer t.End()
		w = &taskWriter{w: w, t: t}
	}
	whole := wholeForRange(ctx, node, off, n)
	if rg, ok := node.op.(Ranged); ok && !whole {
		// limitWriter refuses to forward past the range's n bytes: an op that
		// over-writes cannot deliver a byte outside the range to the caller, and
		// verified behind it still catches an op that swallows the refusal or a
		// downstream write error.
		lim := &limitWriter{w: w, limit: n}
		inputs := a.inputsOf(ctx, node)
		var err error
		pprof.Do(ctx, pprof.Labels("op", node.recipe.Op), func(ctx context.Context) {
			err = rg.BuildRange(ctx, a.rangeEnvOf(node), node.recipe.Params, inputs, node.size, off, n, lim)
		})
		if cerr := closeInputs(inputs); err == nil {
			err = cerr
		}
		if err != nil {
			return fmt.Errorf("reassemble: %s: %w", node.recipe.Op, err)
		}
		// Ranged's contract is that BuildRange writes exactly n bytes and every byte
		// offered reaches the caller: a short write would otherwise end the pipe as a
		// clean EOF, an over-write pass unseen, and a swallowed downstream write error
		// would truncate the range unseen.
		if err := lim.verified(node.recipe.Op, off, n); err != nil {
			return err
		}
		return nil
	}
	// The op is not Ranged, or is better built whole. If not, a range past the start, or of an
	// object already building, is read from a build of the object shared with every other read
	// of it, and kept: a browse reading an object's blocks otherwise built it from the start
	// for each.
	if !whole && !innerChecks(ctx) && !node.provisional {
		once := isChunk(node) && ctx.Value(runKey{}) != nil
		g, release, err := a.attachGated(ctx, node, off > 0 && !once, true)
		if err != nil {
			return err
		}
		if g != nil {
			defer release()
			_, err := io.Copy(w, io.NewSectionReader(g.reader(ctx), off, n))
			return err
		}
	}
	// Else built whole, discarding the bytes before off and stopping the build once the range
	// has been written, so a range near the end does not wait for the object before it.
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	rw := &rangeWriter{w: w, off: off, end: off + n, stop: cancel}
	var err error
	if innerChecks(ctx) {
		_, err = a.run(cctx, node, rw)
	} else {
		var d Digests
		if d, err = a.exec(cctx, node, rw, digestNone); err == nil && d.Size != node.size {
			err = fmt.Errorf("reassemble: built %d bytes for %s, want %d", d.Size, node.hash, node.size)
		}
	}
	if rw.done { // the range arrived whole; what the stopped build says of the rest is not the caller's
		return nil
	}
	return err
}

// rangeWriter forwards [off, end) of what is written to it, discarding what comes before
// and stopping the build behind it once the range has gone through.
type rangeWriter struct {
	w        io.Writer
	off, end int64
	seen     int64
	done     bool
	stop     context.CancelFunc
}

func (rw *rangeWriter) Write(p []byte) (int, error) {
	s, e := rw.seen, rw.seen+int64(len(p))
	rw.seen = e
	switch {
	case e <= rw.off: // before the range
	case s >= rw.end: // past the range: let the build stop
		rw.finish()
	default:
		if _, err := rw.w.Write(p[max(s, rw.off)-s : min(e, rw.end)-s]); err != nil {
			return 0, err
		}
		if e >= rw.end {
			rw.finish()
		}
	}
	return len(p), nil
}

func (rw *rangeWriter) finish() {
	if !rw.done {
		rw.done = true
		rw.stop()
	}
}

// Size returns object h's length without building it.
func (a *Archive) Size(h Hash) (int64, error) {
	if s, err := a.store.BlobSize(h); err == nil || !errors.Is(err, ErrNotFound) {
		return s, err
	}
	rs, err := a.store.Recipes(h)
	if err != nil {
		return 0, err
	}
	if len(rs) == 0 {
		return 0, fmt.Errorf("%w: %s", ErrNotFound, h)
	}
	return rs[0].Target.Size, nil
}

// Exists reports whether the store has h as a blob or a recipe.
// Views returns the views analyzers derived from h (Emitter.View).
func (a *Archive) Views(h Hash) ([]View, error) { return a.store.Views(h) }

// ViewsOf returns what h is a view of.
func (a *Archive) ViewsOf(h Hash) ([]View, error) { return a.store.ViewsOf(h) }

func (a *Archive) Exists(h Hash) (bool, error) {
	_, err := a.Size(h)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Verify builds h and checks its identity hash and size; with aliases, also the aliases
// recorded for it, which only an alias recorded wrong could fail once the identity matches.
// On a mismatch it builds h again checking every object built on the way, to name the first
// that is wrong, and moves to trash the blobs it read whose bytes have changed (ReasonDamaged),
// so that they count as lost, and an ingest of them stores them again.
// Like every full build, it proves the provisional recipes it builds through.
func (a *Archive) Verify(ctx context.Context, h Hash, aliases bool) (Digests, error) {
	return a.verify(ctx, h, aliases, nil, nil)
}

// verify is Verify, counting the bytes built on count, if set, and as gate admits, if set.
func (a *Archive) verify(ctx context.Context, h Hash, aliases bool, count *Task, gate *idleGate) (Digests, error) {
	release, err := a.pinRead(h)
	if err != nil {
		return Digests{}, err
	}
	defer release()
	n, err := a.plannerFor(ctx).plan(h)
	if err != nil {
		return Digests{}, err
	}
	var rows []Alias
	if aliases {
		if rows, err = a.store.Aliases(h); err != nil {
			return Digests{}, err
		}
	}
	return a.verifyPlanned(ctx, n, rows, count, gate)
}

// verifyPlanned is verify of n, and of its aliases rows.
func (a *Archive) verifyPlanned(ctx context.Context, n *node, rows []Alias, count *Task, gate *idleGate) (Digests, error) {
	h := n.hash
	kinds := make([]DigestKind, len(rows))
	for i, r := range rows {
		kinds[i] = r.Kind
	}
	ah, w, admitted, err := a.newHasher(ctx, kinds, n.size, gate, nil)
	if err != nil {
		return Digests{}, err
	}
	p, vctx := a.startStream(ctx, "verify", h.String(), n.size, nil)
	p.arm()
	if p == nil && count == nil && n.size >= a.shownMin() { // too small to report, but what it builds is shown under it
		vctx, count = a.withTask(ctx, "verify", h.String(), n.size)
		defer count.End()
	}
	_, err = a.execPlanned(vctx, n, &taskWriter{&progressWriter{w: w, p: p}, count}, digestNone)
	admitted()
	p.stop()
	d, got := ah.Sum()
	if err == nil {
		err = built(n, d)
	}
	if err == nil { // the object as verified: objects stored before tables were get theirs here
		a.keepTable(d, tableOf(ah.hs[0]))
	}
	if err != nil {
		if _, ierr := a.execPlanned(withInnerChecks(ctx), n, io.Discard, digestID); ierr != nil {
			err = ierr
		}
		return d, rottenError(err, a.trashRotten(ctx, n))
	}
	for i, r := range rows {
		if !bytes.Equal(r.Digest, got[i].Digest) {
			return d, fmt.Errorf("reassemble: %s: built %s %s, the store records %s", h, r.Kind, got[i].Format(d.Size), r.Format(d.Size))
		}
	}
	return d, nil
}

// Lookup returns every object with digest d. A match by a short checksum (IsShort) is a
// candidate, one of maybe several; see Emitter.Known.
func (a *Archive) Lookup(d Digest) ([]Hash, error) { return a.store.Lookup(d) }

// Parents returns the objects with a recipe that takes h as an input: the containers a
// member appears in, the objects a delta base is a base of. Views are ViewsOf's.
func (a *Archive) Parents(h Hash) ([]Hash, error) { return a.store.Parents(h) }

// RefsOf returns the names of the refs to h, sorted: with Parents, which refs hold a member.
func (a *Archive) RefsOf(h Hash) ([]string, error) { return a.store.RefsOf(h) }

// run builds n to w and checks the result is n's hash and size.
func (a *Archive) run(ctx context.Context, n *node, w io.Writer) (Digests, error) {
	d, err := a.exec(ctx, n, w, digestID)
	if err != nil {
		return d, err
	}
	return d, built(n, d)
}

// runPlanned is run of a node planned for its object, whatever recipe builds it.
func (a *Archive) runPlanned(ctx context.Context, n *node, w io.Writer) (Digests, error) {
	d, err := a.execPlanned(ctx, n, w, digestID)
	if err != nil {
		return d, err
	}
	return d, built(n, d)
}

// execPlanned is exec of a node planned for its object: if what it reads goes missing, the
// rest is built by another plan (retrying).
func (a *Archive) execPlanned(ctx context.Context, n *node, w io.Writer, mode digestMode) (Digests, error) {
	var dg digestWriter = &sizeWriter{}
	if mode == digestID {
		dg = a.newDigester(-1)
	}
	if err := a.retrying(ctx, n, 0, n.size, io.MultiWriter(w, dg), true, func(ctx context.Context, w io.Writer) error {
		_, err := a.exec(ctx, n, w, digestNone)
		return err
	}); err != nil {
		if isLazy(err) { // the last choice tried failed: say why none builds it
			if _, perr := a.planWhole(ctx, n.hash); perr != nil {
				err = perr
			}
		}
		return Digests{}, err
	}
	return dg.Sum(), nil
}

// buildTask is ctx carrying a task for a build of size bytes of n, if large enough to show. One under
// no task is a read of n: nothing else says what is read.
func (a *Archive) buildTask(ctx context.Context, n *node, size int64) (context.Context, *Task) {
	top := TaskOf(ctx) == nil
	switch {
	case n.recipe == nil || size < a.shownMin() || top && size < a.progressMin:
		return ctx, nil
	case top && n.hash != Hash{}:
		return a.withTask(ctx, "read", n.hash.String(), size)
	}
	return a.withTask(ctx, "build", n.recipe.Op, size)
}

// runInner builds n as an input of what is being built, checking its size: its hash is
// checked only withInnerChecks, since a wrong input makes a wrong output, which is checked.
func (a *Archive) runInner(ctx context.Context, n *node, w io.Writer) error {
	ctx, t := a.buildTask(ctx, n, n.size) // under what reads it, its own inputs' under it
	if t != nil {
		defer t.End()
		w = &taskWriter{w: w, t: t}
	}
	if innerChecks(ctx) {
		_, err := a.run(ctx, n, w)
		return err
	}
	d, err := a.exec(ctx, n, w, digestNone)
	if err == nil && d.Size != n.size {
		err = fmt.Errorf("reassemble: built %d bytes for %s, want %d", d.Size, n.hash, n.size)
	}
	return err
}

type innerChecksKey struct{}

// withInnerChecks has builds under ctx check every object's hash, not just the output's.
func withInnerChecks(ctx context.Context) context.Context {
	return context.WithValue(ctx, innerChecksKey{}, true)
}

func innerChecks(ctx context.Context) bool { return ctx.Value(innerChecksKey{}) != nil }

// digestMode is what exec takes of what it builds.
type digestMode int

const (
	digestNone digestMode = iota // the size alone
	digestID                     // and the identity hash
)

// sizeWriter counts what it is given.
type sizeWriter struct{ n int64 }

func (w *sizeWriter) Write(p []byte) (int, error) { w.n += int64(len(p)); return len(p), nil }

// limitWriter forwards at most limit bytes to w and refuses the rest: a Ranged op's
// contract is that BuildRange writes exactly n bytes, and a byte past the range must not
// reach the caller even for a moment. It counts every byte offered, forwarded or refused,
// and keeps the count w accepted, so that an op swallowing either a refusal or a
// downstream write error is still caught by verified behind it.
type limitWriter struct {
	w     io.Writer
	limit int64
	fwd   int64 // bytes w accepted
	got   int64 // bytes offered to Write, forwarded or refused
	over  bool  // an op offered bytes past the range
	err   error // the first error w reported, so a later accepted write cannot hide it
}

func (l *limitWriter) Write(p []byte) (int, error) {
	l.got += int64(len(p))
	var k int64
	if l.fwd < l.limit {
		k = min(int64(len(p)), l.limit-l.fwd)
		n, err := l.w.Write(p[:k])
		if n < 0 {
			n = 0
		}
		if int64(n) > k { // a misbehaving writer cannot have accepted more than offered
			n = int(k)
		}
		l.fwd += int64(n)
		if err == nil && int64(n) < k {
			err = io.ErrShortWrite
		}
		if err != nil {
			if l.err == nil {
				l.err = err
			}
			return n, err
		}
	}
	if k < int64(len(p)) {
		l.over = true
		return int(k), fmt.Errorf("wrote %d bytes, %d past the %d-byte range", l.fwd, int64(len(p))-k, l.limit)
	}
	return len(p), nil
}

// verified checks the range was delivered whole: the op offered exactly n bytes (an op
// that swallows the refusal is caught by the offered count), no downstream write failed
// (an op that swallowed the write error is caught here, even if a later write to a
// non-sticky writer succeeded), and w accepted all n (an op that swallowed a short write
// is caught here, instead of ending the caller's pipe as a clean, short EOF).
func (l *limitWriter) verified(op string, off, n int64) error {
	switch {
	case l.over:
		return fmt.Errorf("reassemble: %s: wrote past the %d-byte range for [%d, +%d)", op, n, off, n)
	case l.err != nil:
		return fmt.Errorf("reassemble: %s: downstream write failed for [%d, +%d): %w", op, off, n, l.err)
	case l.got < n:
		return fmt.Errorf("reassemble: %s: wrote only %d bytes for [%d, +%d), want %d", op, l.got, off, n, n)
	case l.fwd < n:
		return fmt.Errorf("reassemble: %s: delivered only %d of %d bytes for [%d, +%d) to the caller", op, l.fwd, n, off, n)
	}
	return nil
}
func (w *sizeWriter) Sum() Digests { return Digests{Size: w.n} }

// built checks that what was built for n is n.
func built(n *node, d Digests) error {
	if d.ID != n.hash || d.Size != n.size {
		return fmt.Errorf("reassemble: built %s (%d bytes), want %s (%d bytes)", d.ID, d.Size, n.hash, n.size)
	}
	return nil
}

// exec builds n to w and digests it as mode says.
func (a *Archive) exec(ctx context.Context, n *node, w io.Writer, mode digestMode) (Digests, error) {
	ctx = withAheadGroup(ctx)
	if n.provisional {
		return a.execProvisional(ctx, n, w, mode)
	}
	var dg digestWriter = &sizeWriter{}
	if mode == digestID {
		dg = a.newDigester(-1)
	}
	mw := io.MultiWriter(w, dg)
	if n.blob || n.isHeld() {
		r, err := a.openStored(ctx, n)
		if err != nil {
			return Digests{}, err
		}
		defer r.Close()
		if _, err := io.Copy(mw, r); err != nil {
			return Digests{}, err
		}
		return dg.Sum(), nil
	}
	inputs := a.inputsOf(ctx, n)
	var err error
	pprof.Do(ctx, pprof.Labels("op", n.recipe.Op), func(ctx context.Context) { err = n.op.Build(ctx, a, n.recipe.Params, inputs, n.size, mw) })
	if cerr := closeInputs(inputs); err == nil {
		err = cerr
	}
	if err != nil {
		return Digests{}, fmt.Errorf("reassemble: %s: %w", n.recipe.Op, err)
	}
	return dg.Sum(), nil
}

// inputsOf are the inputs n's op builds from.
func (a *Archive) inputsOf(ctx context.Context, n *node) []Input {
	ctx = under(ctx, n.hash)
	inputs := make([]Input, len(n.inputs))
	for i, c := range n.inputs {
		if n.recipe.Inputs[i].Ref == nil {
			inputs[i] = inlineInput(n.recipe.Inputs[i].Data)
		} else {
			inputs[i] = &nodeInput{a: a, ctx: ctx, n: c, of: n, i: i}
		}
	}
	return inputs
}

func closeInputs(inputs []Input) error {
	var err error
	for _, in := range inputs {
		if ni, ok := in.(*nodeInput); ok {
			if cerr := ni.close(); err == nil {
				err = cerr
			}
		}
	}
	return err
}

// CreateTemp gives ops scratch space from the store.
func (a *Archive) CreateTemp() (TempFile, error) { return a.store.CreateTemp() }

// batch runs fn in a batch of the store's of its own, if it has them, with the archive handle
// whose store is that batch: fn writes through it, and so do the goroutines it starts. Called
// on such a handle, fn joins its batch. Closures name their parameter a, to use it for
// everything they do.
func (a *Archive) batch(fn func(a *Archive) error) error {
	if a.work != nil { // inside work: its batch
		return fn(a)
	}
	if sb, ok := a.store.(ScopedBatcher); ok {
		w := a.pins.startWork(a)
		err := sb.BatchScope(func(s Store) error { return fn(&Archive{archive: a.archive, store: s, work: w}) })
		releaseClaims(w.takeClaims()) // committed, or rolled back for another rescan to redo
		a.pins.endWork(a, w, err == nil)
		return err
	}
	if b, ok := a.store.(Batcher); ok {
		return b.Batch(func() error { return fn(a) })
	}
	return fn(a)
}

type inlineInput []byte

func (b inlineInput) Size() int64                    { return int64(len(b)) }
func (b inlineInput) Open() (io.ReadCloser, error)   { return io.NopCloser(bytes.NewReader(b)), nil }
func (b inlineInput) ReaderAt() (io.ReaderAt, error) { return bytes.NewReader(b), nil }
func (b inlineInput) Stored() bool                   { return true }

func (b inlineInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	if off < 0 || n < 0 {
		return nil, fmt.Errorf("reassemble: inline input: negative range [%d, +%d)", off, n)
	}
	if off >= int64(len(b)) {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return io.NopCloser(bytes.NewReader(b[off : off+min(n, int64(len(b))-off)])), nil
}

// sectionCloser is a section of a reader, closing it (a stored blob) when the reader is.
type sectionCloser struct {
	*io.SectionReader
	close func() error
}

func (s *sectionCloser) Close() error { return s.close() }

// nodeInput is an input that is a stored blob, or is built on demand: streamed through a
// pipe for Open, and for ReaderAt read through its op if Random, else built once to a
// temporary file, read as it is written.
type nodeInput struct {
	a       *Archive
	ctx     context.Context
	n       *node // nil until node, if planned lazily: input i of of
	of      *node
	i       int
	mu      sync.Mutex // guards n
	ra      io.ReaderAt
	closers []func() error
}

// node is the input's node, chosen now if it was not yet.
func (in *nodeInput) node() (*node, error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.n == nil {
		n, err := in.of.input(in.ctx, in.i)
		if err != nil {
			return nil, err
		}
		in.n = n
	}
	return in.n, nil
}

// openStored reads a node that needs no building.
func (a *Archive) openStored(ctx context.Context, n *node) (Blob, error) {
	switch {
	case n.held != nil:
		return heldBlob{io.NewSectionReader(n.held, 0, n.size), func() error { return nil }}, nil
	case n.holding != nil:
		b, err := a.openHeld(ctx, n)
		if err != nil {
			return nil, fmt.Errorf("%s: held bytes let go since planned: %w", n.hash, err)
		}
		return b, nil
	case n.copy:
		return a.openCopy(n.hash, n.size)
	case n.trash:
		return a.openTrashed(n.hash, n.size)
	}
	return a.openBlob(n.hash)
}

// openBlob opens the blob h of a plan.
func (a *Archive) openBlob(h Hash) (Blob, error) {
	b, err := a.store.OpenBlob(h)
	if errors.Is(err, ErrNotFound) {
		err = &goneError{h, err}
	}
	return b, err
}

// again plans the input again after n, its node, failed with err, if that may help.
func (in *nodeInput) again(n *node, err error) bool {
	m := in.a.replan(in.ctx, n, err)
	if m == nil {
		return false
	}
	in.mu.Lock()
	in.n = m
	in.mu.Unlock()
	return true
}

func (in *nodeInput) Size() int64 {
	if in.of != nil {
		return in.of.recipe.Inputs[in.i].Size()
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.n.size
}

// Stored is false of an input that cannot be had: opening it says why.
func (in *nodeInput) Stored() bool {
	n, err := in.node()
	return err == nil && (n.blob || n.isHeld())
}

func (in *nodeInput) Open() (io.ReadCloser, error) {
	n, err := in.node()
	if err != nil {
		return nil, err
	}
	if n.blob || n.isHeld() {
		b, err := in.a.openStored(in.ctx, n)
		if err == nil {
			return b, nil
		}
		if in.again(n, err) {
			return in.Open()
		}
		return nil, err
	}
	if r := in.shared(n, 0, n.size, false); r != nil {
		return r, nil
	}
	return in.a.pipe(in.ctx, n), nil
}

// wholeInput is the size from which an input read whole by OpenRange is built whole: a
// BuildRange may use one core and hold the range in memory.
const wholeInput = 1 << 20

func (in *nodeInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	nd, err := in.node()
	if err != nil {
		return nil, err
	}
	if off == 0 && n >= nd.size && n >= wholeInput {
		return in.Open()
	}
	if off >= 0 && n >= 0 && !nd.blob && !nd.isHeld() && !nd.provisional {
		// A Ranged op builds a range without what comes before it: a build in progress is
		// no help unless it has reached the range.
		_, ranged := nd.op.(Ranged)
		if r := in.shared(nd, off, min(n, max(nd.size-off, 0)), ranged); r != nil {
			return r, nil
		}
	}
	return in.a.openRange(in.ctx, nd, off, n)
}

// shared reads [off, off+n) of a build of the input, planned as nd, already running or
// kept, if there is one, and with reached only if it has written that far.
func (in *nodeInput) shared(nd *node, off, n int64, reached bool) io.ReadCloser {
	if innerChecks(in.ctx) { // which checks each build, and a shared one is not
		return nil
	}
	g, release, _ := in.a.attach(in.ctx, nd, false)
	if g == nil {
		return nil
	}
	if reached && g.has() < off+n {
		release()
		return nil
	}
	return &sharedReader{io.NewSectionReader(g.reader(in.ctx), off, n), release}
}

// pipe builds n in a goroutine, for reading as it is written.
func (a *Archive) pipe(ctx context.Context, n *node) *pipeReader {
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		w, end := a.copying(ctx, n, pw)
		err := a.retrying(ctx, n, 0, n.size, w, false, func(ctx context.Context, w io.Writer) error { return a.runInner(ctx, n, w) })
		end(err)
		pw.CloseWithError(err)
	}()
	return &pipeReader{pr, done}
}

// pipeReader's Close waits for the build feeding it to finish, so the temporary files its
// inputs made are gone when Close returns. A reader that has read everything would
// otherwise return before them, and a process exiting then left them behind: 532 MB from
// verifying one encrypted ext4 image.
type pipeReader struct {
	*io.PipeReader
	done chan struct{}
}

func (r *pipeReader) Close() error {
	r.PipeReader.Close() // stops a build the reader left before its end
	<-r.done
	return nil
}

func (in *nodeInput) ReaderAt() (io.ReaderAt, error) {
	if in.ra != nil {
		return in.ra, nil
	}
	n, err := in.node()
	if err != nil {
		return nil, err
	}
	if n.blob || n.isHeld() || n.provisional {
		b, err := in.a.openStored(in.ctx, n)
		if err != nil {
			if in.again(n, err) {
				return in.ReaderAt()
			}
			return nil, err
		}
		in.ra, in.closers = b, append(in.closers, b.Close)
		return b, nil
	}
	if r, ok := n.op.(Random); ok && !innerChecks(in.ctx) {
		inputs := in.a.inputsOf(in.ctx, n)
		in.closers = append(in.closers, func() error { return closeInputs(inputs) })
		ra, release, err := r.ReaderAt(in.ctx, in.a, n.recipe.Params, inputs, n.size)
		if err != nil {
			if in.again(n, err) {
				return in.ReaderAt()
			}
			return nil, err
		}
		re := &replanning{a: in.a, ctx: in.ctx, n: n, r: ra}
		in.ra, in.closers = re, append(in.closers, release, re.close)
		return re, nil
	}
	if !innerChecks(in.ctx) { // which checks the input whole before it is read
		g, release, err := in.a.attach(in.ctx, n, true)
		if err != nil {
			return nil, err
		}
		in.ra, in.closers = g.reader(in.ctx), append(in.closers, release)
		return in.ra, nil
	}
	f, err := in.a.store.CreateTemp()
	if err != nil {
		return nil, err
	}
	in.closers = append(in.closers, f.Discard)
	if err := in.a.retrying(in.ctx, n, 0, n.size, f, false, func(ctx context.Context, w io.Writer) error { return in.a.runInner(ctx, n, w) }); err != nil {
		return nil, err
	}
	in.ra = f
	return f, nil
}

func (in *nodeInput) close() error {
	var err error
	for _, c := range slices.Backward(in.closers) {
		if cerr := c(); err == nil {
			err = cerr
		}
	}
	in.ra, in.closers = nil, nil
	return err
}

// VerifyAll verifies each of hs as Verify does, jobs at once (at least one), largest first,
// reporting the pass's progress as pack's is reported, and calls done with each as it
// finishes, from one goroutine at a time. It returns early only if ctx ends.
func (a *Archive) VerifyAll(ctx context.Context, hs []Hash, aliases bool, jobs int, done func(Hash, error)) error {
	sizes := map[Hash]int64{}
	var todo []Hash
	for _, h := range hs {
		if _, ok := sizes[h]; ok {
			continue
		}
		size, err := a.Size(h)
		if err != nil {
			done(h, err)
			sizes[h] = 0
			continue
		}
		sizes[h] = size
		todo = append(todo, h)
	}
	slices.SortStableFunc(todo, func(x, y Hash) int { return cmp.Compare(sizes[y], sizes[x]) })
	prog := newProgress(a, "verifying", todo, sizes)
	prog.countByTask()
	defer prog.stop()
	var mu sync.Mutex
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(max(jobs, 1))
	for _, h := range todo {
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				return err
			}
			prog.begin(h)
			// Not among Tasks, which show an object only from WithProgressMin's size: a count.
			count := &Task{a: a}
			prog.track(h, count)
			_, err := a.verify(gctx, h, aliases, count, nil)
			prog.end(h)
			mu.Lock()
			defer mu.Unlock()
			done(h, err)
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}
	return ctx.Err()
}
