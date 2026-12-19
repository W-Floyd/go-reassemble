package reassemble

import (
	"context"
	"slices"
	"sync"
)

// memBudget holds delta searches to size bytes of memory at once. A search that fits goes
// ahead, whatever waits: a semaphore taking them in turn kept every small pair behind one
// waiting for half the budget (the trial's packs reserved all 32 GB with 15 used). Large
// ones, over an eighth of it, take turns among themselves, so none is passed over by later
// large ones; small ones may pass them.
type memBudget struct {
	mu         sync.Mutex
	cond       *sync.Cond
	size, used int64
	large      []*int64 // waiting, in arrival order
}

func newMemBudget(size int64) *memBudget {
	b := &memBudget{size: size}
	b.cond = sync.NewCond(&b.mu)
	return b
}

// acquire waits until n bytes, at most size, are free and it is n's turn.
func (b *memBudget) acquire(ctx context.Context, n int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	me, large := &n, n > b.size/8
	if large {
		b.large = append(b.large, me)
	}
	stop := context.AfterFunc(ctx, func() {
		b.mu.Lock()
		b.cond.Broadcast()
		b.mu.Unlock()
	})
	defer stop()
	for b.used+n > b.size || large && b.large[0] != me {
		if err := ctx.Err(); err != nil {
			if large {
				b.large = slices.DeleteFunc(b.large, func(p *int64) bool { return p == me })
				b.cond.Broadcast()
			}
			return err
		}
		b.cond.Wait()
	}
	if large {
		b.large = b.large[1:]
		b.cond.Broadcast()
	}
	b.used += n
	return nil
}

func (b *memBudget) release(n int64) {
	b.mu.Lock()
	b.used -= n
	b.cond.Broadcast()
	b.mu.Unlock()
}
