package reassemble

import (
	"container/list"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
)

// buildAhead is the memory inputs built ahead may fill, across the process: CopySegments
// starts the next inputs it will stream while it streams the current one, so that one's
// last moments, which leave cores idle (a database's last cells, its next one's planning),
// overlap the next one's build. A map tar of rebuilt databases ran at 71 MB/s, each
// database alone at 100. 0: inputs are built only when read. The CLI's -tune build-ahead
// sets it.
var buildAhead atomic.Int64

func init() {
	buildAhead.Store(256 << 20)
	buildAheadSmall.Store(16 << 20)
}

// SetBuildAhead sets the memory inputs built ahead may fill, across the process (256 MiB; 0:
// none are built ahead), and returns what it was. Builds in progress take it up; lowered, what
// they hold is let go as it is read.
func SetBuildAhead(n int64) (old int64) {
	old = buildAhead.Swap(n)
	wake(budget.admit())
	return old
}

// aheadInputs is how many inputs past the latest one read CopySegments builds ahead. Each
// is a build in progress, holding what its op holds besides what it has buffered.
const aheadInputs = 2

// Past aheadInputs, small inputs are built further ahead, up to aheadSmallInputs while those
// started ahead hold up to buildAheadSmall: each input costs a start-up (plan lookups, a blob
// read, an op's setup) that only overlapping hides. A zip of 8,087 small deflated files
// built in 1.0 s two ahead, 0.23 s 128 ahead.
const aheadSmallInputs = 128

// buildAheadSmall is how many bytes of small inputs one CopySegments builds ahead, within
// buildAhead. More helps delta chunks (4 MiB each) whose bases are read from a slow disk: at a
// simulated 5 ms a read they were made at 0.6 GB/s with 16 MiB, 1.0 with 64, 1.1 with 128.
// Each also holds its base's window, outside buildAhead: four builds at once took 20-45% more
// memory with 64 MiB, and were no faster on 16 cores. The CLI's -tune build-ahead-small sets
// it.
var buildAheadSmall atomic.Int64

// SetBuildAheadSmall sets how many bytes of small inputs, such as delta chunks, one build
// builds ahead (16 MiB), and returns what it was. Builds in progress take it up.
func SetBuildAheadSmall(n int64) (old int64) { return buildAheadSmall.Swap(n) }

// aheadOK is whether to start an input of size bytes i places past the one being read, those
// between holding pending bytes.
func aheadOK(i int, pending, size int64) bool {
	return i <= aheadInputs || i <= aheadSmallInputs && pending+size <= buildAheadSmall.Load()
}

const (
	aheadChunk    = 1 << 20
	aheadMinChunk = 64 << 10
)

// aheadLive is how many chunks an input being read may hold: it no longer takes budget, so
// that the reader never waits on inputs further ahead.
const aheadLive = 4

var chunks = sync.Pool{New: func() any { b := make([]byte, aheadChunk); return &b }}

// aheadBudget is buildAhead's: the bytes buffered by inputs not yet read. A fill waits for a
// grant before it reads a chunk, in turn, first come first served, but for the first chunk
// of a build holding none, which no other build's unread inputs make wait. Each reader has
// a lock of its own: with one for the process, every chunk woke every reader and fill
// waiting, 1,400 of them live, each in turn on the one lock.
type aheadBudget struct {
	mu   sync.Mutex
	used int64
	wait list.List // of *aheadReq
}

var budget aheadBudget

// aheadGroup is one build's share of the budget: what its ahead inputs hold, and those
// waiting. Under budget.mu.
type aheadGroup struct {
	used    int64
	waiting list.List // of *aheadReq
}

type aheadGroupKey struct{}

// withAheadGroup gives what builds under ctx a share of the budget of its own, unless it
// has one: the top-level build's.
func withAheadGroup(ctx context.Context) context.Context {
	if ctx.Value(aheadGroupKey{}) != nil {
		return ctx
	}
	return context.WithValue(ctx, aheadGroupKey{}, &aheadGroup{})
}

type aheadReq struct {
	n       int64
	g       *aheadGroup // nil: none
	r       *aheadReader
	el, gel *list.Element // in wait and g.waiting
	granted atomic.Bool
}

func (b *aheadBudget) fits(n int64) bool { return b.used == 0 || b.used+n <= buildAhead.Load() }

func (b *aheadBudget) grant(q *aheadReq) {
	if q.el != nil {
		b.wait.Remove(q.el)
		q.g.waiting.Remove(q.gel)
		q.el, q.gel = nil, nil
	}
	b.used += q.n
	if q.g != nil {
		q.g.used += q.n
	}
	q.granted.Store(true)
}

// request asks for n bytes for r, granted at once if r's build holds none, or they fit and
// no one waits.
func (b *aheadBudget) request(r *aheadReader, n int64) *aheadReq {
	q := &aheadReq{n: n, g: r.g, r: r}
	b.mu.Lock()
	defer b.mu.Unlock()
	if q.g != nil && q.g.used == 0 || b.wait.Len() == 0 && b.fits(n) {
		b.grant(q)
		return q
	}
	if q.g == nil {
		q.g = &aheadGroup{}
	}
	q.el, q.gel = b.wait.PushBack(q), q.g.waiting.PushBack(q)
	return q
}

// resize sets a granted q to n bytes (0: let go), and returns the readers its grants wake,
// which the caller wakes holding no reader's lock.
func (b *aheadBudget) resize(q *aheadReq, n int64) []*aheadReader {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= q.n - n
	var woken []*aheadReader
	if g := q.g; g != nil {
		if g.used -= q.n - n; g.used == 0 && g.waiting.Len() > 0 {
			w := g.waiting.Front().Value.(*aheadReq)
			b.grant(w)
			woken = append(woken, w.r)
		}
	}
	q.n = n
	return append(woken, b.admitLocked()...)
}

// admit grants what now fits, and returns the readers to wake, as resize does.
func (b *aheadBudget) admit() []*aheadReader {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.admitLocked()
}

func (b *aheadBudget) admitLocked() (woken []*aheadReader) {
	for b.wait.Len() > 0 {
		w := b.wait.Front().Value.(*aheadReq)
		if !b.fits(w.n) {
			break
		}
		b.grant(w)
		woken = append(woken, w.r)
	}
	return woken
}

// cancel withdraws q, unless it was granted, which it reports.
func (b *aheadBudget) cancel(q *aheadReq) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if q.granted.Load() {
		return true
	}
	if q.el != nil {
		b.wait.Remove(q.el)
		q.g.waiting.Remove(q.gel)
		q.el, q.gel = nil, nil
	}
	return false
}

func wake(rs []*aheadReader) {
	for _, r := range rs {
		r.mu.Lock()
		r.cond.Broadcast()
		r.mu.Unlock()
	}
}

// aheadReader reads src on a goroutine of its own, into chunks: up to buildAhead in all
// before it is first read, and a few at a time once it is.
type aheadReader struct {
	src   io.ReadCloser
	chunk int // its chunks' size: aheadChunk (pooled), or its input's if smaller
	g     *aheadGroup
	done  chan struct{} // closed as fill returns

	mu     sync.Mutex
	cond   *sync.Cond // its fill's and its reader's, under mu
	q      []*[]byte
	n      []int       // bytes in each chunk of q
	owed   []*aheadReq // each chunk's grant, nil if it took none
	off    int         // read of q[0]
	live   bool
	closed bool
	err    error
}

// newAheadReader reads src, of size bytes, ahead, in chunks of at most aheadChunk: smaller
// for a small src, which may be one of aheadSmallInputs (128 pooled chunks: 128 MiB), but
// not under aheadMinChunk: a zip of 8,087 small files built in 0.65 s with chunks of each
// file's size, 0.5 s with 64 KiB or 1 MiB (cause not found).
func newAheadReader(ctx context.Context, src io.ReadCloser, size int64) *aheadReader {
	r := &aheadReader{src: src, chunk: int(min(aheadChunk, max(aheadMinChunk, size+1)))}
	r.g, _ = ctx.Value(aheadGroupKey{}).(*aheadGroup)
	r.cond = sync.NewCond(&r.mu)
	r.done = make(chan struct{})
	go func() {
		defer close(r.done)
		r.fill()
	}()
	return r
}

func (r *aheadReader) get() *[]byte {
	if r.chunk == aheadChunk {
		return chunks.Get().(*[]byte)
	}
	b := make([]byte, r.chunk)
	return &b
}

func putChunk(b *[]byte) {
	if len(*b) == aheadChunk {
		chunks.Put(b)
	}
}

// reserve waits for room for the next chunk: a place in the queue once r is read, a grant
// of the budget before. ok is false once r is closed.
func (r *aheadReader) reserve() (q *aheadReq, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		switch {
		case r.closed:
			if q != nil && budget.cancel(q) {
				r.mu.Unlock()
				wake(budget.resize(q, 0))
				r.mu.Lock()
			}
			return nil, false
		case r.live:
			if q != nil && !budget.cancel(q) {
				q = nil
			}
			if q != nil || len(r.q) < aheadLive {
				return q, true
			}
		case q == nil:
			q = budget.request(r, int64(r.chunk))
			continue
		case q.granted.Load():
			return q, true
		}
		r.cond.Wait()
	}
}

func (r *aheadReader) fill() {
	for {
		q, ok := r.reserve()
		if !ok {
			return
		}
		b := r.get()
		n, err := io.ReadFull(r.src, *b)
		if errors.Is(err, io.ErrUnexpectedEOF) {
			err = io.EOF
		}
		var woken []*aheadReader
		if q != nil && int64(n) < q.n {
			woken = budget.resize(q, int64(n))
		}
		r.mu.Lock()
		if r.closed || n == 0 {
			putChunk(b)
			if q != nil {
				woken = append(woken, budget.resize(q, 0)...)
			}
		} else {
			r.q, r.n, r.owed = append(r.q, b), append(r.n, n), append(r.owed, q)
		}
		closed := r.closed
		if err != nil {
			r.err = err
		}
		r.cond.Broadcast()
		r.mu.Unlock()
		wake(woken)
		if closed || err != nil {
			return
		}
	}
}

func (r *aheadReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	if !r.live {
		r.live = true
		r.cond.Broadcast()
	}
	for len(r.q) == 0 && r.err == nil {
		r.cond.Wait()
	}
	if len(r.q) == 0 {
		err := r.err
		r.mu.Unlock()
		return 0, err
	}
	k := copy(p, (*r.q[0])[r.off:r.n[0]])
	var woken []*aheadReader
	if r.off += k; r.off == r.n[0] {
		woken = r.drop()
	}
	r.mu.Unlock()
	wake(woken)
	return k, nil
}

// drop lets go of the first chunk, under mu, and returns the readers its grant wakes.
func (r *aheadReader) drop() []*aheadReader {
	q := r.owed[0]
	putChunk(r.q[0])
	r.q, r.n, r.owed, r.off = r.q[1:], r.n[1:], r.owed[1:], 0
	r.cond.Broadcast()
	if q != nil {
		return budget.resize(q, 0)
	}
	return nil
}

// Close stops the build if it has not ended, and waits for it as src's Close does, and for
// the fill, so nothing of it holds the budget after.
func (r *aheadReader) Close() error {
	r.mu.Lock()
	r.closed = true
	var woken []*aheadReader
	for len(r.q) > 0 {
		woken = append(woken, r.drop()...)
	}
	r.cond.Broadcast()
	r.mu.Unlock()
	wake(woken)
	err := r.src.Close()
	<-r.done
	return err
}
