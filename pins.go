package reassemble

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// GC sweeps what no ref reaches, but work in progress uses objects no ref reaches yet: an
// ingest's members before its ref is set, an object a reader has open after its ref moved
// on. Such work pins them in the store (Store.Pin), so that GC, in this process or another,
// keeps them and whatever builds them. A pin expires unless renewed, so a process that dies
// leaves nothing pinned for long.
//
// An archive pins under two owners. Its write pins cover every object an ingest, pack,
// rescan or proof stores or comes to depend on, pinned before the dependency is written, and
// stay while any such work runs and pinLinger after (for the caller to set a ref). Its read
// pins cover each object open through Build, Open, OpenRange or Verify, and stay
// readLinger after the last reader closes, so that the many short reads of one object cost
// one store write, not one each.

const (
	// pinTTL is how long a pin lasts unless renewed; renewal comes every pinTTL/4.
	pinTTL = 2 * time.Minute
	// DefaultPinLinger is how long an archive's write pins last after its last write work
	// ends: time to set the ref to what an ingest stored.
	DefaultPinLinger = 10 * time.Minute
	// readLinger is how long a read pin lasts after its object's last reader closes.
	readLinger = time.Minute
)

// WithPinLinger sets how long objects an ingest or other write work stored or used stay
// safe from GC once the work ends (DefaultPinLinger): set the ref within it.
func WithPinLinger(d time.Duration) Option { return func(a *Archive) { a.pins.linger = d } }

type pins struct {
	owner  string // this archive's; write pins are owner+"/w", read pins owner+"/r"
	linger time.Duration

	// wmu is held by write work's own pin changes, store writes included: they only ever
	// hold up other write work, which waits for the store's write lock anyway.
	wmu     sync.Mutex
	writing atomic.Int32  // write work in progress, changed under wmu
	mine    map[Hash]bool // write pins taken since the last release
	// works are the batches open (Archive.batch), each pinning under an owner of its own: a
	// batch that rolls back takes only its own pins with it, and no other work has skipped
	// writing a pin on account of one the rollback removed. lingering are those that ended,
	// until when their pins last.
	works     map[*work]struct{}
	lingering map[string]time.Time

	// rmu is held only for memory, never across a store call: a reader whose object is
	// pinned never waits for another's first open, which may wait for another process.
	rmu     sync.Mutex
	readers map[Hash]*reader
	running bool          // the renewer
	stop    chan struct{} // closed to stop it
	done    chan struct{} // closed once it has stopped
	closed  bool          // Close: no renewer is started again
	// smu orders the store writes of read pins, first opens' and ReleasePins': one process's
	// writes share one connection, so this costs them nothing.
	smu sync.Mutex
}

type reader struct {
	n     int           // open
	until time.Time     // with none open, when to stop renewing
	ready chan struct{} // closed once the pin is written, or has failed (err)
	err   error
}

func newPinOwner() string {
	host, _ := os.Hostname()
	b := make([]byte, 6)
	rand.Read(b)
	return fmt.Sprintf("%s:%d:%s", host, os.Getpid(), hex.EncodeToString(b))
}

// writing marks write work in progress until the returned func is called: its pins are
// renewed meanwhile, and left to expire pinLinger after the last such work ends.
func (a *Archive) writing() (end func()) {
	p := &a.pins
	p.wmu.Lock()
	p.writing.Add(1)
	p.wmu.Unlock()
	p.rmu.Lock()
	a.renewLocked()
	p.rmu.Unlock()
	return func() {
		p.wmu.Lock()
		defer p.wmu.Unlock()
		if p.writing.Add(-1) == 0 && len(p.mine) > 0 {
			p.mine = nil
			if err := a.store.RenewPins(p.owner+"/w", a.now().Add(p.linger)); err != nil {
				a.logf("pins: %v", err)
			}
		}
	}
}

// ReleasePins lets GC have what this archive's finished work used, without waiting out
// WithPinLinger or a reader's linger: for a caller that has set the refs it wants, or wants
// none, such as before it exits. Write work still running, and readers still open, keep
// their pins.
func (a *Archive) ReleasePins() error {
	p := &a.pins
	now := a.now()
	p.smu.Lock()
	p.rmu.Lock()
	var idle []Hash
	for h, r := range p.readers {
		if r.n == 0 {
			idle = append(idle, h)
			delete(p.readers, h)
		}
	}
	p.rmu.Unlock()
	// Under smu: a reader opening one of these again writes its pin after this.
	err := a.pinReads(idle, now)
	p.smu.Unlock()
	if err != nil {
		return err
	}
	p.wmu.Lock()
	defer p.wmu.Unlock()
	// What ended batches pinned lapses now; those still running keep theirs.
	var errs []error
	for o := range p.lingering {
		errs = append(errs, a.store.RenewPins(o, now))
		delete(p.lingering, o)
	}
	if p.writing.Load() > 0 {
		return errors.Join(errs...)
	}
	p.mine = nil
	return errors.Join(append(errs, a.store.RenewPins(p.owner+"/w", now))...)
}

// pin keeps hs from GC for the archive's write work, and returns those it had not pinned
// already. Call it before writing anything that depends on them, and before checking that
// they exist: what GC removes after the pin is written it would have kept, and what it
// removed before, the check finds gone.
func (a *Archive) pin(hs ...Hash) (fresh []Hash, err error) {
	if len(hs) == 0 {
		return nil, nil
	}
	if a.work != nil {
		return a.work.pin(a, hs)
	}
	p := &a.pins
	p.wmu.Lock()
	until := a.now().Add(p.linger)
	if p.writing.Load() > 0 {
		until = a.now().Add(max(pinTTL, p.linger))
	}
	if p.mine == nil {
		p.mine = map[Hash]bool{}
	}
	for _, h := range hs {
		if !p.mine[h] {
			p.mine[h] = true
			fresh = append(fresh, h)
		}
	}
	p.wmu.Unlock()
	return fresh, a.store.Pin(p.owner+"/w", hs, until)
}

// pinRead keeps h from GC while it is read, until release. Its first reader writes the pin
// and later ones need not; one arriving while the first is writing it waits for it, so none
// reads h unpinned, but a reader of another object does not wait. A SoonPinner's pin holds
// off this process's GC at once and another's once written, a moment later: a read racing
// that GC can fail, never return wrong bytes.
func (a *Archive) pinRead(h Hash) (release func(), err error) {
	if a.work != nil {
		return func() {}, a.work.pinRead(a, h)
	}
	p := &a.pins
	p.rmu.Lock()
	r := p.readers[h]
	first := r == nil
	if first {
		r = &reader{ready: make(chan struct{})}
		p.readers[h] = r
	}
	r.n++
	p.rmu.Unlock()
	if first {
		p.smu.Lock()
		err := a.pinReads([]Hash{h}, a.now().Add(pinTTL))
		p.smu.Unlock()
		p.rmu.Lock()
		if r.err = err; err != nil {
			delete(p.readers, h)
		} else {
			a.renewLocked()
		}
		close(r.ready)
		p.rmu.Unlock()
	}
	<-r.ready
	if r.err != nil {
		return nil, r.err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			p.rmu.Lock()
			if r.n--; r.n == 0 {
				r.until = a.now().Add(readLinger)
			}
			p.rmu.Unlock()
		})
	}, nil
}

// pinReads writes read pins: without waiting for the store's write lock where the store
// allows (SoonPinner), so a read never queues behind a batch's commit.
func (a *Archive) pinReads(hs []Hash, until time.Time) error {
	if sp, ok := a.store.(SoonPinner); ok {
		sp.PinSoon(a.pins.owner+"/r", hs, until)
		return nil
	}
	return a.store.Pin(a.pins.owner+"/r", hs, until)
}

// renewLocked starts the renewer if it is not running, unless the archive is closed. p.rmu
// is held.
func (a *Archive) renewLocked() {
	p := &a.pins
	if p.running || p.closed {
		return
	}
	p.running = true
	p.stop, p.done = make(chan struct{}), make(chan struct{})
	go (&Archive{archive: a.archive, store: a.root}).renew(p.stop, p.done)
}

// renew renews the archive's pins every pinTTL/4 while there is write work or a reader,
// open or lingering, and stops when there is none, or at stop.
func (a *Archive) renew(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	t := time.NewTicker(pinTTL / 4)
	defer t.Stop()
	p := &a.pins
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		now := a.now()
		p.rmu.Lock()
		var read []Hash
		for h, r := range p.readers {
			select {
			case <-r.ready:
			default:
				continue // its first reader is writing its pin
			}
			if r.n == 0 && now.After(r.until) {
				delete(p.readers, h) // its pin expires pinTTL after its last renewal
				continue
			}
			read = append(read, h)
		}
		writing := p.writing.Load() > 0
		p.wmu.Lock()
		var owners []string
		for w := range p.works {
			owners = append(owners, w.owner)
		}
		p.wmu.Unlock()
		if !writing && len(read) == 0 && len(owners) == 0 {
			p.running = false
			p.rmu.Unlock()
			return
		}
		p.rmu.Unlock()
		var err error
		if writing {
			err = a.store.RenewPins(p.owner+"/w", now.Add(max(pinTTL, p.linger)))
		}
		for _, o := range owners {
			if err == nil {
				err = a.store.RenewPins(o, now.Add(max(pinTTL, p.linger)))
			}
		}
		if err == nil && len(read) > 0 {
			err = a.pinReads(read, now.Add(pinTTL))
		}
		if err != nil {
			a.logf("pins: %v", err)
		}
	}
}

// Close stops renewing the archive's pins and waits for the renewer to exit, so nothing of
// the archive's touches its store after. It writes nothing to the store, which may be closed
// already: the pins it took expire on their own, read pins within pinTTL and write pins
// WithPinLinger after their work ended, so a ref can still be set to what it ingested. Call
// ReleasePins first to release them at once. Close once the archive's work has ended; an
// archive used after it renews no pins. It discards the builds kept for random reads
// (WithBuildCache).
func (a *Archive) Close() error {
	p := &a.pins
	p.rmu.Lock()
	p.closed = true
	running, stop, done := p.running, p.stop, p.done
	p.running = false
	p.rmu.Unlock()
	if running {
		close(stop)
		<-done
	}
	return a.dropKept()
}

// work is the pins of one batch of write work: what it stores or reads, and so depends on,
// pinned under an owner of its own, in its batch, and kept alive while it runs.
type work struct {
	owner string
	mu    sync.Mutex // across the store write, so a second pin of h waits for the first's
	mine  map[Hash]bool
	looks lookCache // planning's lookups while its batch holds writes no one else sees

	freeMu sync.Mutex // Archive.lockFrees

	claimsMu sync.Mutex
	claims   []func() // rescan claims let go of, released at the next commit (claimObject)
}

// keepClaim holds unlock, a rescan claim's release, until the work's next commit.
func (w *work) keepClaim(unlock func()) {
	w.claimsMu.Lock()
	w.claims = append(w.claims, unlock)
	w.claimsMu.Unlock()
}

// takeClaims returns the claims let go of so far, whose writes the next commit holds.
func (w *work) takeClaims() []func() {
	w.claimsMu.Lock()
	defer w.claimsMu.Unlock()
	cl := w.claims
	w.claims = nil
	return cl
}

func releaseClaims(cl []func()) {
	for _, u := range cl {
		u()
	}
}

var workSeq atomic.Uint64

func (p *pins) startWork(a *Archive) *work {
	w := &work{owner: fmt.Sprintf("%s/w%d", p.owner, workSeq.Add(1)), mine: map[Hash]bool{}}
	p.wmu.Lock()
	if p.works == nil {
		p.works = map[*work]struct{}{}
	}
	p.works[w] = struct{}{}
	p.wmu.Unlock()
	p.rmu.Lock()
	a.renewLocked()
	p.rmu.Unlock()
	return w
}

// endWork lets w's pins lapse pinLinger from now, as the archive's own do: what an ingest
// stored is pinned until its caller has set the refs it wants. A failed work's pins went
// with its batch.
func (p *pins) endWork(a *Archive, w *work, ok bool) {
	now := a.now()
	p.wmu.Lock()
	delete(p.works, w)
	linger := ok && len(w.mine) > 0
	if linger {
		if p.lingering == nil {
			p.lingering = map[string]time.Time{}
		}
		p.lingering[w.owner] = now.Add(p.linger)
	}
	for o, until := range p.lingering {
		if now.After(until) {
			delete(p.lingering, o)
		}
	}
	p.wmu.Unlock()
	if linger {
		if err := a.root.RenewPins(w.owner, now.Add(p.linger)); err != nil {
			a.logf("pins: %v", err)
		}
	}
}

// pin is Archive.pin for work: written through a, in the work's batch, each once, as renew
// keeps them.
func (w *work) pin(a *Archive, hs []Hash) (fresh []Hash, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	seen := map[Hash]bool{}
	for _, h := range hs {
		if !w.mine[h] && !seen[h] {
			seen[h] = true
			fresh = append(fresh, h)
		}
	}
	if len(fresh) == 0 {
		return nil, nil
	}
	if err := a.store.Pin(w.owner, fresh, a.now().Add(max(pinTTL, a.pins.linger))); err != nil {
		return nil, err
	}
	for _, h := range fresh {
		w.mine[h] = true
	}
	return fresh, nil
}

// pinRead pins h for the work, once: a read inside write work is covered like what it
// stores, and no release is owed.
func (w *work) pinRead(a *Archive, h Hash) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.mine[h] {
		return nil
	}
	if err := a.store.Pin(w.owner, []Hash{h}, a.now().Add(max(pinTTL, a.pins.linger))); err != nil {
		return err
	}
	w.mine[h] = true
	return nil
}
