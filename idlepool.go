package reassemble

import (
	"context"
	"io"
	"runtime"
	"slices"
	"sync"
	"time"
)

// WithIngestAliases has Ingest compute the aliases of each object it stores (off by
// default): on alias workers that take an object as soon as it is stored, while its bytes are
// likely still in the page cache, and run only on cores ingest leaves idle (idleGate). Ingest
// waits for them before it returns. What they could not take, such as an object whose read
// failed, is left for Aliases or AliasesFrom. Optional kinds (Store.OptionalAliasKinds) are
// hashed too while the ingest's own work runs, and given up when it ends.
func WithIngestAliases(on bool) Option { return func(a *Archive) { a.ingestAliases = on } }

// WithIngestProofs has Ingest prove the provisional recipes it stores (on by default): each
// built through its recipe on the same idle cores as WithIngestAliases' work, its kept bytes
// released before Ingest returns. Off, ingest ends sooner, and they wait for Prove, a whole
// read, or an alias pass.
func WithIngestProofs(on bool) Option { return func(a *Archive) { a.ingestProofs = on } }

// DefaultAliasPin bounds the scratch copies of decomposed objects kept for the alias
// workers to read instead of building the objects again, across every pool alive: scratch
// disk, not memory. Past it they are built: a map tar's 41 GB of plain text, over the
// earlier 2 GiB, was rebuilt from every database in it, 9 minutes after its ingest.
const DefaultAliasPin = 64 << 30

// WithAliasPin sets the scratch space the alias workers may hold (DefaultAliasPin).
func WithAliasPin(n int64) Option { return func(a *Archive) { a.SetAliasPin(n) } }

// SetAliasPin changes WithAliasPin's bound while the archive is in use: lowered, what is held
// is let go as it is read, and no more taken till it fits.
func (a *Archive) SetAliasPin(n int64) { a.aliasPin.Store(n) }

// idlePool is one ingest's work done on cores it leaves idle: aliases (WithIngestAliases) and
// proofs (WithIngestProofs). An object that needs both is built once for them.
type idlePool struct {
	a      *Archive
	ctx    context.Context
	kinds  []DigestKind // optional ones last; none without WithIngestAliases
	proofs bool
	drop   *aliasDrop
	task   *Task // the pool's: bytes queued, and taken
	gate   *idleGate
	takes  chan struct{} // shared with other pools: one held for each object being taken; may be nil
	wg     sync.WaitGroup

	mu      sync.Mutex
	cond    *sync.Cond
	queue   []aliasItem
	seen    map[Hash]bool
	closed  bool
	pending []aliasResult
	rep     AliasReport
	proved  ProveReport
	left    int // queued when ingest's own work ended
	owes    int // queued or being taken

	top *earlyRead
}

// earlyRead is the top object read for its aliases while ingest reads it, before it is named.
type earlyRead struct {
	done chan struct{}
	d    Digests
	as   []Alias
	err  error
}

// early starts reading the top object, in place, as ingest does: it is read once more anyway,
// and the largest object, its read can take longest; its rows are recorded only if it is the
// object ingest names. Not if its head and size are stored: it is probably stored already.
//
// With top, it reads no further than ingest has, until ingest's own work ends: just behind
// it, what it reads is likely still in the page cache, which for a 40 GB map tar.gz was
// half the file's size. Behind a hash pass at disk speed it still falls back to disk.
func (p *idlePool) early(sec *io.SectionReader, top *streamProgress) error {
	if p == nil || len(p.kinds) == 0 {
		return nil
	}
	hd := p.a.newHeadDigester()
	if _, err := io.Copy(hd, io.NewSectionReader(sec, 0, min(sec.Size(), headSize))); err != nil {
		return err
	}
	if hs, err := p.a.store.Heads(hd.Sum(), sec.Size()); err != nil || len(hs) > 0 {
		return err
	}
	e := &earlyRead{done: make(chan struct{})}
	p.top = e
	p.wg.Go(func() {
		defer close(e.done)
		size := sec.Size()
		ctx, t := p.a.withTask(p.ctx, "alias", "", size) // named once ingest names it
		defer t.End()
		ah, w, done, err := p.a.newHasher(ctx, p.kinds, size, p.gate, p.drop)
		if err != nil {
			e.err = err
			return
		}
		w = &taskWriter{w: w, t: t}
		buf := make([]byte, min(size, passBuffer))
		for off := int64(0); off < size && e.err == nil; {
			n := min(int64(len(buf)), size-off)
			for top != nil && top.furthest() < off+n && !p.drop.dropped.Load() && ctx.Err() == nil {
				time.Sleep(earlyPoll)
			}
			if _, e.err = sec.ReadAt(buf[:n], off); e.err == nil {
				_, e.err = w.Write(buf[:n])
			}
			off += n
		}
		if e.err == nil {
			e.err = ctx.Err()
		}
		done()
		e.d, e.as = ah.Sum()
	})
	return nil
}

// earlyPoll is how often early checks whether ingest has read on: a pass buffer at the
// slowest pace worth following (map databases, ~30 MB/s) takes longer.
const earlyPoll = 10 * time.Millisecond

type aliasItem struct {
	h         Hash
	size      int64
	known     io.ReaderAt // nil: read from the store
	pin       *source     // what known reads, pinned; nil if it lasts
	proof     bool        // its provisional recipe proven by the build
	synthetic bool        // no aliases taken
}

// startIdle starts s's alias workers, if the archive takes aliases at ingest and the
// store has kinds to take. Their task, a top one named name, lasts until finish: it may
// outlast the ingest's. Pools given the same takes work on no more objects at once between
// them than it holds.
func (a *Archive) startIdle(ctx context.Context, name string, takes chan struct{}) (*idlePool, error) {
	proofs := a.ingestProofs && a.proofHold.Load() > 0
	var kinds, optional []DigestKind
	if a.ingestAliases {
		var err error
		if kinds, optional, err = a.aliasKinds(); err != nil {
			return nil, err
		}
	}
	if len(kinds)+len(optional) == 0 && !proofs {
		return nil, nil
	}
	drop := &aliasDrop{optional: map[DigestKind]bool{}}
	for _, k := range optional {
		drop.optional[k] = true
	}
	p := &idlePool{a: a, kinds: append(kinds, optional...), proofs: proofs, drop: drop, gate: a.gateStart(), takes: takes, seen: map[Hash]bool{}}
	p.ctx, p.task = a.withTask(context.WithValue(ctx, taskKey{}, nil), "aliases", name, 0)
	p.cond = sync.NewCond(&p.mu)
	for range a.jobs {
		p.wg.Go(p.work)
	}
	return p, nil
}

// add queues d, to be read from known if that is not nil and can still be read then: pin,
// if not nil, is the scratch copy known is read from, pinned so that it outlives the
// ingest's use of it until it is read; otherwise known lasts until finish.
func (p *idlePool) add(d Digests, known io.ReaderAt, pin *source) {
	if p == nil || len(p.kinds) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen[d.ID] || p.closed {
		return
	}
	p.seen[d.ID] = true
	p.task.grow(d.Size)
	it := aliasItem{h: d.ID, size: d.Size}
	switch {
	case known == nil:
	case pin == nil:
		it.known = known
	case p.a.aliasPinned.Add(d.Size) <= p.a.aliasPin.Load() && pin.pin():
		it.known, it.pin = known, pin
	default:
		p.a.aliasPinned.Add(-d.Size)
	}
	p.queue = append(p.queue, it)
	p.owes++
	p.cond.Signal()
}

// addProof queues d, an object with a provisional recipe, to be proven on idle cores, its
// aliases taken from the same build unless it is synthetic.
func (p *idlePool) addProof(d Digests, synthetic bool) {
	if p == nil || !p.proofs {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed { // seen or not: stored again since it was proven, it is to be proven again
		return
	}
	p.seen[d.ID] = true
	p.task.grow(d.Size)
	p.queue = append(p.queue, aliasItem{h: d.ID, size: d.Size, proof: true, synthetic: synthetic})
	p.owes++
	p.cond.Signal()
}

func (p *idlePool) work() {
	for {
		p.mu.Lock()
		for len(p.queue) == 0 && !p.closed {
			p.cond.Wait()
		}
		if len(p.queue) == 0 {
			p.mu.Unlock()
			return
		}
		it := p.queue[0]
		p.queue = p.queue[1:]
		p.mu.Unlock()
		if p.takes != nil {
			p.task.gateWait() // those that hold them do so at the gate, mostly
			p.takes <- struct{}{}
			p.task.gateMove(-1, 0)
		}
		r := p.take(it)
		if p.takes != nil {
			<-p.takes
		}
		p.record(r)
		p.mu.Lock()
		p.owes--
		p.mu.Unlock()
	}
}

// owed is how many objects are queued or being taken.
func (p *idlePool) owed() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.owes
}

// ownWorkEnded gives up the optional kinds: what is hashing them stops, and nothing more
// starts on them.
func (p *idlePool) ownWorkEnded() {
	if p != nil {
		p.drop.dropped.Store(true)
	}
}

func (p *idlePool) take(it aliasItem) aliasResult {
	if it.proof {
		kinds := p.kinds
		if it.synthetic {
			kinds = nil
		}
		return p.a.aliasOne(p.ctx, it.h, it.size, kinds, nil, p.gate, p.drop, nil)
	}
	if it.pin == nil {
		return p.a.aliasOne(p.ctx, it.h, it.size, p.kinds, it.known, p.gate, p.drop, nil)
	}
	defer func() {
		it.pin.unpin()
		p.a.aliasPinned.Add(-it.size)
	}()
	if !it.pin.begin() {
		return p.a.aliasOne(p.ctx, it.h, it.size, p.kinds, nil, p.gate, p.drop, nil)
	}
	defer it.pin.end()
	return p.a.aliasOne(p.ctx, it.h, it.size, p.kinds, it.known, p.gate, p.drop, nil)
}

func (p *idlePool) record(r aliasResult) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.task.Add(r.size)
	p.proved.add(r)
	switch {
	case r.err != nil && p.ctx.Err() != nil:
		// the ingest failed
	case r.err != nil:
		p.rep.Failed++
		p.a.logf("%s: aliases: %v", r.h, r.err)
	case r.read:
		p.rep.Objects++
		p.rep.Bytes += r.size
		p.rep.Added += len(r.as)
		p.pending = append(p.pending, r)
		if len(p.pending) == aliasBatch {
			p.flush()
		}
	}
}

// flush records the aliases computed. They join the ingest's batch, and commit with the
// objects they are of. p.mu is held.
func (p *idlePool) flush() {
	for _, r := range p.pending {
		if err := p.a.store.AddAliases(r.h, r.size, r.as); err != nil {
			p.rep.Failed++
			p.a.logf("%s: aliases: %v", r.h, err)
		}
	}
	p.pending = p.pending[:0]
}

// finish takes top, read from known if that is not nil, and waits for the workers to take
// everything queued, with every core theirs now that ingest's own work is done. top is nil
// if the ingest failed.
func (p *idlePool) finish(top *Digests, known io.ReaderAt) {
	if p == nil {
		return
	}
	end := time.Now()
	p.ownWorkEnded()
	p.mu.Lock()
	p.left = len(p.queue)
	p.mu.Unlock()
	if top != nil && len(p.kinds) > 0 {
		if e := p.top; e != nil {
			<-e.done
			if e.err == nil && e.d == *top {
				p.mu.Lock()
				p.seen[top.ID] = true
				p.mu.Unlock()
				p.task.grow(top.Size)
				p.record(p.lacking(aliasResult{h: top.ID, size: top.Size, as: e.as, read: true}))
			}
		}
		p.add(*top, known, nil)
	}
	p.mu.Lock()
	p.closed = true
	p.cond.Broadcast()
	p.mu.Unlock()
	p.wg.Wait()
	p.task.End()
	p.a.gateRelease()
	p.mu.Lock()
	p.flush()
	p.mu.Unlock()
	if top == nil && p.rep.Objects == 0 && p.rep.Failed == 0 {
		return // a rescan group that stored nothing: one line per group would drown the log
	}
	p.a.logf("aliases of %d objects (%d bytes) during ingest, %d failed; %d provisional recipes proven (%d bytes released), %d disproven; %d queued at its end, done %s after",
		p.rep.Objects, p.rep.Bytes, p.rep.Failed, p.proved.Proven, p.proved.Released, p.proved.Disproven, p.left, time.Since(end).Round(time.Millisecond))
}

// lacking keeps of r's aliases those of kinds its object has no row of.
func (p *idlePool) lacking(r aliasResult) aliasResult {
	have, err := p.a.store.Aliases(r.h)
	if err != nil {
		r.err = err
		return r
	}
	r.as = slices.DeleteFunc(r.as, func(x Alias) bool {
		return slices.ContainsFunc(have, func(y Alias) bool { return y.Kind == x.Kind })
	})
	return r
}

// idleGate admits alias work onto cores ingest leaves idle. Goroutines have no priorities,
// and ingest's work is not all on its slots (the pass, compression, preflate's threads), so
// it watches the process's CPU time: ingest's share is that less the core-time alias work
// held. Alias work may use the cores ingest left idle at its busiest over the last
// gateWindow, less a reserve, and halves what it may once the process saturates. A CPU-bound
// ingest is busiest often enough that alias work then waits for its end: on an M4, two
// spinning goroutines beside one slowed it 10 to 20%. Alias work takes cores a chunk at a
// time, so it yields within one chunk's hashing. It counts physical cores: a hardware
// thread beside a busy sibling is not idle: counting threads, a 20-core, 40-thread server
// running ingest on 25 still gave alias work 16% of samples.
type idleGate struct {
	mu     sync.Mutex
	cond   *sync.Cond
	cores  float64 // GOMAXPROCS, at most the physical cores
	limit  float64 // cores alias work may use
	inUse  int
	held   time.Duration // core-time alias work held since the last tick
	since  time.Time     // when inUse last changed
	opened bool
	always bool // no CPU time to watch: alias work is never held back
	stop   chan struct{}
}

const (
	gateTick   = 20 * time.Millisecond
	gateWindow = 12      // ticks
	gateChunk  = 4 << 20 // bytes hashed per admission
)

func newIdleGate() *idleGate {
	g := &idleGate{cores: float64(gateCores(runtime.GOMAXPROCS(0), physicalCores())), stop: make(chan struct{}), since: time.Now()}
	g.cond = sync.NewCond(&g.mu)
	go g.watch()
	return g
}

// gateCores is the cores the gate shares out: procs, at most the physical cores if known.
func gateCores(procs, physical int) int {
	if physical > 0 {
		return min(procs, physical)
	}
	return procs
}

// account adds the core-time held since inUse last changed. g.mu is held.
func (g *idleGate) account(now time.Time) {
	g.held += time.Duration(g.inUse) * now.Sub(g.since)
	g.since = now
}

func (g *idleGate) watch() {
	t := time.NewTicker(gateTick)
	defer t.Stop()
	reserve := max(1, g.cores/8)
	cpu0, ok := processCPU()
	if !ok {
		g.mu.Lock()
		g.always = true
		g.mu.Unlock()
		g.open()
		return
	}
	wall0 := time.Now()
	var busiest [gateWindow]float64 // ingest's cores, per tick
	for i := 0; ; i++ {
		select {
		case <-g.stop:
			return
		case now := <-t.C:
			cpu, _ := processCPU()
			wall := now.Sub(wall0).Seconds()
			busy := (cpu - cpu0).Seconds() / wall
			cpu0, wall0 = cpu, now
			g.mu.Lock()
			g.account(now)
			alias := g.held.Seconds() / wall
			g.held = 0
			ingest := max(0, busy-alias)
			if busy > g.cores-0.5 && alias > 0 {
				ingest = g.cores // how much more it wants is hidden
			}
			busiest[i%gateWindow] = ingest
			if ingest >= g.cores {
				g.limit /= 2
			} else {
				g.limit = max(0, g.cores-reserve-slices.Max(busiest[:]))
			}
			g.cond.Broadcast()
			g.mu.Unlock()
		}
	}
}

// admit waits until ok, or the gate is open, and has the task ctx carries say so. g.mu is held.
func (g *idleGate) admit(ctx context.Context, ok func() bool) error {
	t, waits := TaskOf(ctx), 0
	for {
		if err := ctx.Err(); err != nil {
			t.gateMove(-waits, 0)
			return err
		}
		if g.opened || ok() {
			t.gateMove(-waits, 1)
			return nil
		}
		if waits == 0 {
			t.gateWait()
			waits = 1
		}
		g.cond.Wait() // woken each tick
	}
}

// acquire waits until cost more cores may be used.
func (g *idleGate) acquire(ctx context.Context, cost int) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.admit(ctx, func() bool { return float64(g.inUse+cost) <= g.limit }); err != nil {
		return err
	}
	g.account(time.Now())
	g.inUse += cost
	return nil
}

// acquireUpTo waits until a core may be used, and takes as many as may, up to want.
func (g *idleGate) acquireUpTo(ctx context.Context, want int) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.admit(ctx, func() bool { return g.limit-float64(g.inUse) >= 1 }); err != nil {
		return 0, err
	}
	n := want
	if !g.opened {
		n = min(want, int(g.limit-float64(g.inUse)))
	}
	g.account(time.Now())
	g.inUse += n
	return n, nil
}

// release gives back what acquire or acquireUpTo gave ctx.
func (g *idleGate) release(ctx context.Context, cost int) {
	TaskOf(ctx).gateMove(0, -1)
	g.mu.Lock()
	g.account(time.Now())
	g.inUse -= cost
	g.cond.Broadcast()
	g.mu.Unlock()
}

// open admits everything from now on.
func (g *idleGate) open() { g.setOpen(true) }

// setOpen admits everything, or again only what ingest leaves idle.
func (g *idleGate) setOpen(v bool) {
	g.mu.Lock()
	g.opened = v || g.always
	g.cond.Broadcast()
	g.mu.Unlock()
}

// gateStart is the archive's gate for a starting ingest's alias work: one for every pool
// alive, so that pools outlasting their ingests (IngestDeferred) share the idle cores rather
// than each taking them. It admits only idle cores while any ingest's own work runs, but for FinishFirst.
func (a *Archive) gateStart() *idleGate {
	a.gateMu.Lock()
	defer a.gateMu.Unlock()
	if a.gate == nil {
		a.gate = newIdleGate()
	}
	a.gateUsers++
	a.ingesting++
	a.gateSet()
	return a.gate
}

// gateUse is the archive's gate for work that is no part of an ingest: open while none runs.
func (a *Archive) gateUse() *idleGate {
	a.gateMu.Lock()
	defer a.gateMu.Unlock()
	if a.gate == nil {
		a.gate = newIdleGate()
		a.gateSet()
	}
	a.gateUsers++
	return a.gate
}

// idleTakes bounds what the pools that outlast their ingests work on at once: with many files stored
// and still to be proven, each pool's workers would else have an object of their own open.
func (a *Archive) idleTakes() chan struct{} {
	a.gateMu.Lock()
	defer a.gateMu.Unlock()
	if a.takes == nil {
		a.takes = make(chan struct{}, max(a.jobs, 1))
	}
	return a.takes
}

// gateIngestEnded opens the gate to every core once no ingest's own work is running.
func (a *Archive) gateIngestEnded() {
	a.gateMu.Lock()
	defer a.gateMu.Unlock()
	a.ingesting--
	a.gateSet()
}

// gateSet opens the gate, or has it admit only idle cores. gateMu is held.
func (a *Archive) gateSet() {
	if a.gate != nil {
		a.gate.setOpen(a.ingesting == 0 || a.finishing > 0)
	}
}

// FinishFirst has what is left to do of files ingested (IngestDeferred's wait, VerifyIngested) take
// cores as the ingests under way do, not only those they leave idle, until done is called: so that
// files are finished one after another, not all at the end.
func (a *Archive) FinishFirst() (done func()) {
	add := func(n int) {
		a.gateMu.Lock()
		defer a.gateMu.Unlock()
		a.finishing += n
		a.gateSet()
	}
	add(1)
	return sync.OnceFunc(func() { add(-1) })
}

// CPU is the CPU time the process has used, and how many cores there are for it, a core's hardware
// threads counted as one. ok is false if it is not known.
func CPU() (used time.Duration, cores int, ok bool) {
	used, ok = processCPU()
	return used, gateCores(runtime.GOMAXPROCS(0), physicalCores()), ok
}

// gateRelease stops the gate once no pool uses it.
func (a *Archive) gateRelease() {
	a.gateMu.Lock()
	defer a.gateMu.Unlock()
	if a.gateUsers--; a.gateUsers == 0 {
		a.gate.close()
		a.gate = nil
	}
}

func (g *idleGate) close() { close(g.stop) }

// gatedWriter hashes into an aliasHasher a chunk at a time, each admitted by the gate and
// hashed in full before the next is asked for, so that what it holds is what it uses.
type gatedWriter struct {
	ctx  context.Context
	g    *idleGate
	ah   *aliasHasher
	cost int
	held bool
	n    int // since admitted
}

func (w *gatedWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		if !w.held {
			if err := w.g.acquire(w.ctx, w.cost); err != nil {
				return total - len(p), err
			}
			w.held = true
		}
		k := min(len(p), gateChunk-w.n)
		w.ah.Write(p[:k])
		w.n += k
		p = p[k:]
		if w.n == gateChunk {
			w.end()
		}
	}
	return total, nil
}

// end gives back the cores held, once what was written is hashed.
func (w *gatedWriter) end() {
	if w.held {
		w.ah.m.wait()
		w.g.release(w.ctx, w.cost)
		w.held, w.n = false, 0
	}
}
