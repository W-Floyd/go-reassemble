// Package membudget bounds the memory of work done at once.
package membudget

import (
	"context"
	"sync"
)

// Budget lets through what holds so many bytes at once, by estimate.
type Budget struct {
	mu         sync.Mutex
	cond       *sync.Cond
	size, used int64
}

func New(size int64) *Budget {
	b := &Budget{size: size}
	b.cond = sync.NewCond(&b.mu)
	return b
}

// Resize sets how many.
func (b *Budget) Resize(n int64) {
	b.mu.Lock()
	b.size = n
	b.mu.Unlock()
	b.cond.Broadcast()
}

// Acquire waits for n bytes, until release. One over all of it goes alone.
func (b *Budget) Acquire(ctx context.Context, n int64) (release func(), err error) {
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
	return func() { b.Release(n) }, nil
}

// UpTo takes as many shares of n bytes as are free, at most most.
func (b *Budget) UpTo(most int, n int64) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := int(max(0, min(int64(most), (b.size-b.used)/n)))
	b.used += int64(k) * n
	return k
}

// Release gives back n bytes of Acquire or UpTo.
func (b *Budget) Release(n int64) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
	b.cond.Broadcast()
}
