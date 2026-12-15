package reassemble

import (
	"errors"
	"io"
	"sync"
)

// BuildAhead is the memory inputs built ahead may fill, across the process: CopySegments
// starts the next inputs it will stream while it streams the current one, so that one's
// last moments, which leave cores idle (a database's last cells, its next one's planning),
// overlap the next one's build. A map tar of rebuilt databases ran at 71 MB/s, each
// database alone at 100. 0: inputs are built only when read. The CLI's -tune build-ahead
// sets it.
var BuildAhead int64 = 256 << 20

// aheadInputs is how many inputs past the latest one read CopySegments builds ahead. Each
// is a build in progress, holding what its op holds besides what it has buffered.
const aheadInputs = 2

const aheadChunk = 1 << 20

// aheadLive is how many chunks an input being read may hold: it no longer takes budget, so
// that the reader never waits on inputs further ahead.
const aheadLive = 4

var (
	aheadMu   sync.Mutex
	aheadCond = sync.NewCond(&aheadMu)
	aheadUsed int64 // bytes buffered by inputs not yet read
	chunks    = sync.Pool{New: func() any { b := make([]byte, aheadChunk); return &b }}
)

// aheadReader reads src on a goroutine of its own, into chunks: up to BuildAhead in all
// before it is first read, and a few at a time once it is.
type aheadReader struct {
	src    io.ReadCloser
	q      []*[]byte
	n      []int  // bytes in each chunk of q
	owed   []bool // whether each chunk of q took budget
	off    int    // read of q[0]
	live   bool
	closed bool
	err    error
}

func newAheadReader(src io.ReadCloser) *aheadReader {
	r := &aheadReader{src: src}
	go r.fill()
	return r
}

func (r *aheadReader) fill() {
	for {
		b := chunks.Get().(*[]byte)
		n, err := io.ReadFull(r.src, *b)
		if errors.Is(err, io.ErrUnexpectedEOF) {
			err = io.EOF
		}
		aheadMu.Lock()
		for !r.closed && (r.live && len(r.q) >= aheadLive || !r.live && aheadUsed > 0 && aheadUsed+int64(n) > BuildAhead) {
			aheadCond.Wait()
		}
		if r.closed {
			aheadMu.Unlock()
			chunks.Put(b)
			return
		}
		if n > 0 {
			r.q, r.n, r.owed = append(r.q, b), append(r.n, n), append(r.owed, !r.live)
			if !r.live {
				aheadUsed += int64(n)
			}
		} else {
			chunks.Put(b)
		}
		if err != nil {
			r.err = err
		}
		aheadCond.Broadcast()
		aheadMu.Unlock()
		if err != nil {
			return
		}
	}
}

func (r *aheadReader) Read(p []byte) (int, error) {
	aheadMu.Lock()
	defer aheadMu.Unlock()
	if !r.live {
		r.live = true
		aheadCond.Broadcast()
	}
	for len(r.q) == 0 && r.err == nil {
		aheadCond.Wait()
	}
	if len(r.q) == 0 {
		return 0, r.err
	}
	k := copy(p, (*r.q[0])[r.off:r.n[0]])
	if r.off += k; r.off == r.n[0] {
		r.drop()
	}
	return k, nil
}

// drop lets go of the first chunk. aheadMu is held.
func (r *aheadReader) drop() {
	if r.owed[0] {
		aheadUsed -= int64(r.n[0])
	}
	chunks.Put(r.q[0])
	r.q, r.n, r.owed, r.off = r.q[1:], r.n[1:], r.owed[1:], 0
	aheadCond.Broadcast()
}

// Close stops the build if it has not ended, and waits for it as src's Close does.
func (r *aheadReader) Close() error {
	aheadMu.Lock()
	r.closed = true
	for len(r.q) > 0 {
		r.drop()
	}
	aheadCond.Broadcast()
	aheadMu.Unlock()
	return r.src.Close()
}
