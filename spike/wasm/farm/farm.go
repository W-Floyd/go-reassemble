// Package farm has the browsers that look at a page diff for pack: a reassemble.Differ that uses the cores
// it has here first, and lends what is over. No lender is waited for while a core here is idle: what it was
// lent is then made here too, and the first to have it wins.
package farm

import (
	"crypto/rand"
	"encoding/binary"
	"runtime"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/hdiffpatch"
)

const (
	// maxJob is the most base and target lent: a browser's module takes some six times it.
	maxJob = 64 << 20
	// maxSlots is the most jobs an address holds: 32 cores, and a job ahead for each.
	maxSlots = 64
	// maxLate is how many jobs in a row a lender may be late with.
	maxLate = 3
	// auditEvery: one patch in so many is made here too, if there is a core idle, and a lender's first.
	auditEvery = 16
)

// lateBy is how long past what a job should take it is before it goes ahead of other work here.
var lateBy = 2 * time.Second

// Farm is hdiffpatch's Differ, but for who diffs. Pack must run with more jobs than there are cores
// here, or it has none to lend.
type Farm struct {
	hdiffpatch.Differ
	dir string

	mu      sync.Mutex
	changed *sync.Cond // anything below
	local   int        // slots free here; those that race are not taken from it, so hold nothing up
	races   int
	waiting int // diffs with no slot anywhere
	urgent  int // lent jobs that are to be made here next
	lenders map[*lender]bool
	jobs    map[string]*job
	last    int
	banned  map[string]time.Time // addresses, and until when
	stats   Stats
}

// Stats are what was done since the start.
type Stats struct {
	Lenders int `json:"lenders"`
	Slots   int `json:"slots"`
	Lent    int `json:"lent"`    // diffs lenders made
	Local   int `json:"local"`   // and those made here, never lent
	Taken   int `json:"taken"`   // lent, but made here sooner
	Failed  int `json:"failed"`  // lent, and wrong, failed or left with
	Late    int `json:"late"`    // lent, and made here ahead of other work, or answered late
	Audited int `json:"audited"` // lent, and made here too to compare
	Thrown  int `json:"thrown"`  // lenders refused more
	// Of those lent: bytes sent, as they were and as sent, and received; and what packing and checking took here.
	Raw     int64         `json:"raw"`
	Sent    int64         `json:"sent"`
	Got     int64         `json:"got"`
	Packing time.Duration `json:"packing"`
	Checks  time.Duration `json:"checks"`
	Diffing time.Duration `json:"diffing"` // here, races included
	Diffed  int64         `json:"diffed"`  // bytes of base and target, in Diffing
}

type diffFunc func(base, target []byte) ([]byte, any, error)

// job is a diff lent, in memory of its own: one made here too may go on after pack has its patch.
type job struct {
	id           string
	n            int
	by           *lender
	base, target []byte
	both         []byte // base and target
	make         diffFunc
	answer       chan []byte // one: a patch, or nil if it failed

	pack    sync.Once
	body    []byte // as sent, once asked for: a lender that never asks costs no more than a copy
	packing time.Duration

	// Under Farm.mu.
	held   bool // it takes one of by's slots
	here   bool // being made here, or was
	urgent bool // and not here yet
	failed bool
	over   bool
	lent   int // the size of the lender's patch, once taken
}

// New serves the lenders' side from dir, which build.sh made, and diffs on local cores here (0: all).
func New(dir string, local int) *Farm {
	if local <= 0 {
		local = runtime.GOMAXPROCS(0)
	}
	f := &Farm{dir: dir, local: local, lenders: map[*lender]bool{}, jobs: map[string]*job{}, banned: map[string]time.Time{}}
	f.changed = sync.NewCond(&f.mu)
	return f
}

func (f *Farm) Diff(base, target []byte) ([]byte, any, error) {
	return f.diff(base, target, f.Differ.Diff)
}

func (f *Farm) DiffThreads(base, target []byte, threads int) ([]byte, any, error) {
	return f.diff(base, target, func(b, t []byte) ([]byte, any, error) { return f.Differ.DiffThreads(b, t, threads) })
}

func (f *Farm) diff(base, target []byte, make diffFunc) ([]byte, any, error) {
	if l := f.slot(len(base)+len(target) <= maxJob); l != nil {
		return f.lend(l, base, target, make)
	}
	p, params, err := f.timed(base, target, make)
	f.mu.Lock()
	f.local++
	f.stats.Local++
	f.changed.Broadcast()
	f.mu.Unlock()
	return p, params, err
}

func (f *Farm) timed(base, target []byte, make diffFunc) ([]byte, any, error) {
	n, start := int64(len(base)+len(target)), time.Now() // before make scrambles them
	p, params, err := make(base, target)
	f.mu.Lock()
	f.stats.Diffing += time.Since(start)
	f.stats.Diffed += n
	f.mu.Unlock()
	return p, params, err
}

// slot waits for one, and takes it: nil is here.
func (f *Farm) slot(lendable bool) *lender {
	f.mu.Lock()
	defer f.mu.Unlock()
	for waited := false; ; waited = true {
		var most *lender
		for l := range f.lenders {
			if lendable && l.slots > 0 && (most == nil || l.slots > most.slots) {
				most = l
			}
		}
		here := f.local > 0 && f.urgent == 0
		if here || most != nil {
			if waited {
				f.changed.Broadcast() // one fewer waits
			}
			if here {
				f.local--
				return nil
			}
			most.slots--
			return most
		}
		f.waiting++
		f.changed.Wait()
		f.waiting--
	}
}

var encoders = sync.Pool{New: func() any {
	e, _ := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
	return e
}}

// sent is j as it is sent.
func (j *job) sent() []byte {
	j.pack.Do(func() {
		start := time.Now()
		b := binary.LittleEndian.AppendUint32(make([]byte, 0, len(j.both)/2), uint32(len(j.base)))
		b = binary.LittleEndian.AppendUint32(b, uint32(len(j.target)))
		e := encoders.Get().(*zstd.Encoder)
		j.body = e.EncodeAll(j.both, b)
		encoders.Put(e)
		j.packing = time.Since(start)
	})
	return j.body
}

type made struct {
	patch  []byte
	params any
	err    error
}

// lend gives by a job, and returns the first right patch, by's or one made here.
func (f *Farm) lend(by *lender, base, target []byte, mk diffFunc) ([]byte, any, error) {
	both := append(append(make([]byte, 0, len(base)+len(target)), base...), target...)
	j := &job{id: rand.Text(), by: by, base: both[:len(base):len(base)], target: both[len(base):], both: both, make: mk, answer: make(chan []byte, 1), held: true}

	f.mu.Lock()
	f.last++
	j.n = f.last
	f.jobs[j.id] = j
	by.say(j.id)
	late := time.AfterFunc(f.expected(len(both)), func() { f.late(j) })
	f.changed.Broadcast()
	f.mu.Unlock()
	defer late.Stop()

	here := make(chan made, 1)
	go f.race(j, here)
	gone := by.gone
	for {
		select {
		case patch := <-j.answer:
			start := time.Now()
			ok := patch != nil && right(j.base, j.target, patch)
			took := time.Since(start)
			if patch != nil && !ok {
				f.throwOut(by, "it sent a wrong delta")
			}
			f.mu.Lock()
			f.release(j)
			if !ok {
				f.fail(j)
				f.mu.Unlock()
				continue // for the one made here
			}
			j.lent = len(patch)
			by.late = 0
			s := &f.stats
			s.Lent, s.Raw, s.Sent, s.Got = s.Lent+1, s.Raw+int64(len(both)), s.Sent+int64(len(j.sent())), s.Got+int64(len(patch))
			s.Packing, s.Checks = s.Packing+j.packing, s.Checks+took
			f.finish(j)
			audit := !j.here && !by.auditing && by.taken%auditEvery == 0
			by.taken++
			by.auditing = by.auditing || audit
			f.mu.Unlock()
			if audit {
				go f.audit(j)
			}
			return patch, hdiffpatch.Params{}, nil
		case <-gone:
			gone = nil
			f.mu.Lock()
			f.fail(j)
			f.mu.Unlock()
		case m := <-here:
			f.mu.Lock()
			if !j.failed {
				f.stats.Taken++
				by.say("-" + j.id)
			}
			f.finish(j)
			f.mu.Unlock()
			return m.patch, m.params, m.err
		}
	}
}

// expected is how long a lender may take for n bytes: eight times what they take here, as it has a job
// before this one to do, and is slower.
func (f *Farm) expected(n int) time.Duration {
	pace := 60.0 // ns a byte, until some are diffed
	if f.stats.Diffed > 64<<20 {
		pace = float64(f.stats.Diffing) / float64(f.stats.Diffed)
	}
	return lateBy + time.Duration(8*pace*float64(n))
}

// The next four are called with f.mu held.

// release gives back by's slot, once.
func (f *Farm) release(j *job) {
	if j.held {
		j.held = false
		j.by.slots++
		f.changed.Broadcast()
	}
}

func (f *Farm) finish(j *job) {
	j.over = true
	delete(f.jobs, j.id)
	f.release(j)
	if j.urgent {
		j.urgent = false
		f.urgent--
	}
	f.changed.Broadcast()
}

func (f *Farm) fail(j *job) {
	if !j.failed {
		j.failed = true
		f.stats.Failed++
	}
	f.insist(j)
}

// insist has j made here before any new work.
func (f *Farm) insist(j *job) {
	if !j.over && !j.here && !j.urgent {
		j.urgent = true
		f.urgent++
		f.changed.Broadcast()
	}
}

func (f *Farm) late(j *job) {
	f.mu.Lock()
	if j.over || !j.held {
		f.mu.Unlock()
		return
	}
	f.stats.Late++
	f.insist(j)
	j.by.late++
	out := j.by.late >= maxLate
	f.mu.Unlock()
	if out {
		f.throwOut(j.by, "it is too slow")
	}
}

// idle is whether a core here has nothing to do, and no diff waits for one.
func (f *Farm) idle() bool { return f.local-f.races > 0 && f.waiting == 0 && f.urgent == 0 }

// newest is the job lent last that is not made here too: the one its lender is furthest from having done.
func (f *Farm) newest() (last *job) {
	for _, j := range f.jobs {
		if !j.here && (last == nil || j.n > last.n) {
			last = j
		}
	}
	return last
}

// race makes j here, once a core is idle or j is urgent, unless it is over by then. A diff cannot be
// stopped: one that lost holds no slot, so delays no other.
func (f *Farm) race(j *job, here chan<- made) {
	f.mu.Lock()
	for !(j.urgent && f.local > 0) && !(!j.urgent && f.idle() && f.newest() == j) {
		if j.over {
			f.mu.Unlock()
			return
		}
		f.changed.Wait()
	}
	if j.over {
		f.mu.Unlock()
		return
	}
	j.here = true
	slot, race := &f.races, 1
	if j.urgent {
		j.urgent = false
		f.urgent--
		slot, race = &f.local, -1
	}
	*slot += race
	f.changed.Broadcast() // the next newest may race too
	f.mu.Unlock()

	p, params, err := f.timed(j.base, j.target, j.make)
	here <- made{p, params, err}
	f.mu.Lock()
	*slot -= race
	lent := j.lent
	f.changed.Broadcast()
	f.mu.Unlock()
	if err == nil && lent > 0 {
		f.compare(j.by, lent, len(p))
	}
}

// audit makes j here too, once there is nothing else to do.
func (f *Farm) audit(j *job) {
	f.mu.Lock()
	for !f.idle() || f.newest() != nil {
		f.changed.Wait()
	}
	f.races++
	f.mu.Unlock()
	p, _, err := f.timed(j.base, j.target, j.make)
	f.mu.Lock()
	f.races--
	j.by.auditing = false
	f.changed.Broadcast()
	f.mu.Unlock()
	if err == nil {
		f.compare(j.by, j.lent, len(p))
	}
}

// compare throws out a lender whose patch, though right, is larger than need be. It is kept: what it
// costs is some space.
func (f *Farm) compare(by *lender, lent, here int) {
	f.mu.Lock()
	f.stats.Audited++
	f.mu.Unlock()
	if lent > here+here/10+1<<10 {
		f.throwOut(by, "its deltas are larger than need be")
	}
}

// Stats are as of now.
func (f *Farm) Stats() Stats {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.stats
	s.Lenders = len(f.lenders)
	for l := range f.lenders {
		s.Slots += l.all
	}
	return s
}

var _ reassemble.ThreadedDiffer = (*Farm)(nil)
