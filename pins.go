package reassemble

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"sync"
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

	mu      sync.Mutex
	writing int           // write work in progress
	mine    map[Hash]bool // write pins taken since the last release
	readers map[Hash]*reader
	running bool // the renewer
}

type reader struct {
	n     int       // open
	until time.Time // with none open, when to stop renewing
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
	p.mu.Lock()
	p.writing++
	a.renewLocked()
	p.mu.Unlock()
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.writing--; p.writing == 0 && len(p.mine) > 0 {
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
	p.mu.Lock()
	defer p.mu.Unlock()
	now := a.now()
	var idle []Hash
	for h, r := range p.readers {
		if r.n == 0 {
			idle = append(idle, h)
			delete(p.readers, h)
		}
	}
	if err := a.store.Pin(p.owner+"/r", idle, now); err != nil {
		return err
	}
	if p.writing > 0 {
		return nil
	}
	p.mine = nil
	return a.store.RenewPins(p.owner+"/w", now)
}

// pin keeps hs from GC for the archive's write work, and returns those it had not pinned
// already. Call it before writing anything that depends on them, and before checking that
// they exist: what GC removes after the pin is written it would have kept, and what it
// removed before, the check finds gone.
func (a *Archive) pin(hs ...Hash) (fresh []Hash, err error) {
	if len(hs) == 0 {
		return nil, nil
	}
	p := &a.pins
	p.mu.Lock()
	until := a.now().Add(p.linger)
	if p.writing > 0 {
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
	p.mu.Unlock()
	return fresh, a.store.Pin(p.owner+"/w", hs, until)
}

// pinRead keeps h from GC while it is read, until release.
func (a *Archive) pinRead(h Hash) (release func(), err error) {
	p := &a.pins
	p.mu.Lock()
	r := p.readers[h]
	if r == nil {
		// The first reader writes the pin; later ones within its life need not.
		if err := a.store.Pin(p.owner+"/r", []Hash{h}, a.now().Add(pinTTL)); err != nil {
			p.mu.Unlock()
			return nil, err
		}
		r = &reader{}
		p.readers[h] = r
	}
	r.n++
	a.renewLocked()
	p.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			if r.n--; r.n == 0 {
				r.until = a.now().Add(readLinger)
			}
			p.mu.Unlock()
		})
	}, nil
}

// renewLocked starts the renewer if it is not running. p.mu is held.
func (a *Archive) renewLocked() {
	p := &a.pins
	if p.running {
		return
	}
	p.running = true
	go a.renew()
}

// renew renews the archive's pins every pinTTL/4 while there is write work or a reader,
// open or lingering, and stops when there is none.
func (a *Archive) renew() {
	t := time.NewTicker(pinTTL / 4)
	defer t.Stop()
	p := &a.pins
	for range t.C {
		now := a.now()
		p.mu.Lock()
		var read []Hash
		for h, r := range p.readers {
			if r.n == 0 && now.After(r.until) {
				delete(p.readers, h) // its pin expires pinTTL after its last renewal
				continue
			}
			read = append(read, h)
		}
		writing := p.writing > 0
		if !writing && len(read) == 0 {
			p.running = false
			p.mu.Unlock()
			return
		}
		p.mu.Unlock()
		var err error
		if writing {
			err = a.store.RenewPins(p.owner+"/w", now.Add(max(pinTTL, p.linger)))
		}
		if err == nil && len(read) > 0 {
			err = a.store.Pin(p.owner+"/r", read, now.Add(pinTTL))
		}
		if err != nil {
			a.logf("pins: %v", err)
		}
	}
}
