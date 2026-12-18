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

// Past aheadInputs, small inputs are built further ahead, up to aheadSmallInputs while those
// started ahead hold up to aheadSmallBytes: each input costs a start-up (plan lookups, a blob
// read, an op's setup) that only overlapping hides. A zip of 8,087 small deflated files
// built in 1.0 s two ahead, 0.23 s 128 ahead.
const (
	aheadSmallInputs = 128
	aheadSmallBytes  = 16 << 20
)

// aheadOK is whether to start an input of size bytes i places past the one being read, those
// between holding pending bytes.
func aheadOK(i int, pending, size int64) bool {
	return i <= aheadInputs || i <= aheadSmallInputs && pending+size <= aheadSmallBytes
}

const (
	aheadChunk    = 1 << 20
	aheadMinChunk = 64 << 10
)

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
	chunk  int // its chunks' size: aheadChunk (pooled), or its input's if smaller
	q      []*[]byte
	n      []int  // bytes in each chunk of q
	owed   []bool // whether each chunk of q took budget
	off    int    // read of q[0]
	live   bool
	closed bool
	err    error
}

// newAheadReader reads src, of size bytes, ahead, in chunks of at most aheadChunk: smaller
// for a small src, which may be one of aheadSmallInputs (128 pooled chunks: 128 MiB), but
// not under aheadMinChunk: a zip of 8,087 small files built in 0.65 s with chunks of each
// file's size, 0.5 s with 64 KiB or 1 MiB (cause not found).
func newAheadReader(src io.ReadCloser, size int64) *aheadReader {
	r := &aheadReader{src: src, chunk: int(min(aheadChunk, max(aheadMinChunk, size+1)))}
	go r.fill()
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

func (r *aheadReader) fill() {
	for {
		b := r.get()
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
			putChunk(b)
			return
		}
		if n > 0 {
			r.q, r.n, r.owed = append(r.q, b), append(r.n, n), append(r.owed, !r.live)
			if !r.live {
				aheadUsed += int64(n)
			}
		} else {
			putChunk(b)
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
	putChunk(r.q[0])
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
