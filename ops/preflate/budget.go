package preflate

import (
	"runtime"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
)

func init() {
	reassemble.RegisterNative(func() reassemble.Native { return reassemble.Native{Live: Native(), Charged: Charged()} })
}

// DefaultMemory is SetMemory's default.
const DefaultMemory = 16 << 30

// native bounds what preflate-rs holds, outside the Go heap, by estimate: an analyzer from
// Resume or NewAnalyzer is charged for its life, as its holder never waits on another while
// it lives; one inside Stream only while each chunk is analyzed, as Stream waits on its plain
// text's reader between chunks, which may be a stream analyzed inside it.
var native = &budget{size: DefaultMemory}

// calls holds the calls into preflate-rs that do the work to a thread a core: more only
// share the cores, each holding a chunk's worth of memory meanwhile.
var calls = make(chan struct{}, runtime.GOMAXPROCS(0))

// SetMemory sets the bytes analyzers' native memory may take at once, by estimate.
func SetMemory(n int64) { native.resize(n) }

// Charged is the native memory analyzers are charged for now (SetMemory).
func Charged() int64 { return native.held() }

// cost estimates an analyzer's native peak, chunk bytes of plain text at a time, of a
// stream of size bytes (< 0: unknown), as preflate-rs's own count measured it: what it
// decodes, its tokens and predictor, buffers grown by doubling, and, verifying, the
// recompression behind it. A whole 64 MiB chunk peaked at 200 MB, 450 MB verifying; less
// plain text at about 6 times its size, 11 verifying.
func cost(chunk int, verify bool, size int64) int64 {
	plain := int64(chunk)
	if size >= 0 {
		plain = min(plain, max(1<<20, maxRatio*size))
	}
	if verify {
		return min(11*plain, 7*int64(chunk))
	}
	return min(6*plain, 7*int64(chunk)/2)
}

// budget is a weighted semaphore that lets one charge over its size through alone.
type budget struct {
	mu         sync.Mutex
	cond       *sync.Cond
	size, used int64
}

func (b *budget) init() {
	if b.cond == nil {
		b.cond = sync.NewCond(&b.mu)
	}
}

func (b *budget) acquire(n int64) {
	b.mu.Lock()
	b.init()
	for b.used > 0 && b.used+n > b.size {
		b.cond.Wait()
	}
	b.used += n
	b.mu.Unlock()
}

func (b *budget) release(n int64) {
	b.mu.Lock()
	b.init()
	b.used -= n
	b.cond.Broadcast()
	b.mu.Unlock()
}

func (b *budget) resize(n int64) {
	b.mu.Lock()
	b.init()
	b.size = n
	b.cond.Broadcast()
	b.mu.Unlock()
}

func (b *budget) held() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// call runs f, a call into preflate-rs that works, holding one of calls.
func call[T any](f func() T) T {
	calls <- struct{}{}
	defer func() { <-calls }()
	return f()
}
