package xz

import (
	"context"
	"sync"
)

// DefaultMemory is SetMemory's default.
const DefaultMemory = 8 << 30

// held bounds what searches for a file's encoder and builds' encoders past each one's first hold,
// by estimate.
var held = newBudget(DefaultMemory)

// SetMemory sets the bytes of that, across the process. A search waits for its share. No build
// does, which could be on a build of its own input: short of memory, it runs fewer at once.
func SetMemory(n int64) { held.resize(n) }

// Reserve waits for n bytes of SetMemory, until release. One over all of it goes alone. Who holds
// them must wait for no other object.
func Reserve(ctx context.Context, n int64) (release func(), err error) {
	return held.acquire(ctx, n)
}

// EncoderMemory is about what one encoder holds, as measured: a match finder's tables, and the
// links of each byte in the dictionary.
func EncoderMemory(dict uint32, plain int64) int64 {
	return 9*int64(dict)/4 + 11*min(int64(dict), plain) + 1<<20
}

type budget struct {
	mu         sync.Mutex
	cond       *sync.Cond
	size, used int64
}

func newBudget(size int64) *budget {
	b := &budget{size: size}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *budget) resize(n int64) {
	b.mu.Lock()
	b.size = n
	b.mu.Unlock()
	b.cond.Broadcast()
}

func (b *budget) acquire(ctx context.Context, n int64) (release func(), err error) {
	stop := context.AfterFunc(ctx, func() {
		b.mu.Lock() // so that none is between its check and its wait
		b.mu.Unlock()
		b.cond.Broadcast()
	})
	defer stop()
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.used > 0 && b.used+n > b.size {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b.cond.Wait()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.used += n
	return func() { b.release(n) }, nil
}

// upTo takes as many shares of n bytes as are free, at most most.
func (b *budget) upTo(most int, n int64) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := int(max(0, min(int64(most), (b.size-b.used)/n)))
	b.used += int64(k) * n
	return k
}

func (b *budget) release(n int64) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
	b.cond.Broadcast()
}
