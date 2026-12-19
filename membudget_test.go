package reassemble

import (
	"context"
	"testing"
	"time"
)

// A search that fits goes ahead of a large one waiting; large ones take turns; one given up
// leaves its turn to the next.
func TestMemBudget(t *testing.T) {
	type wait struct {
		n      int64
		cancel bool // given up while waiting
	}
	for _, tt := range []struct {
		name  string
		held  int64  // acquired first, released once every waiter has had its chance
		waits []wait // acquired in this order, each in turn
		early []bool // which acquire while held is still held
	}{
		{"a small one passes a large one waiting", 60, []wait{{50, false}, {10, false}}, []bool{false, true}},
		{"a large one waits behind a large one", 60, []wait{{50, false}, {20, false}}, []bool{false, false}},
		{"one given up leaves its turn", 60, []wait{{50, true}, {20, false}}, []bool{false, true}},
		{"what does not fit waits", 95, []wait{{10, false}}, []bool{false}},
	} {
		b := newMemBudget(100)
		if err := b.acquire(context.Background(), tt.held); err != nil {
			t.Fatal(err)
		}
		done := make([]chan error, len(tt.waits))
		cancels := make([]context.CancelFunc, len(tt.waits))
		for i, w := range tt.waits {
			ctx, cancel := context.WithCancel(context.Background())
			cancels[i] = cancel
			done[i] = make(chan error, 1)
			go func() { done[i] <- b.acquire(ctx, w.n) }()
			time.Sleep(20 * time.Millisecond) // queued in order
		}
		for i, w := range tt.waits { // given up once all are queued
			if w.cancel {
				cancels[i]()
				if err := <-done[i]; err == nil {
					t.Errorf("%s: wait %d: acquired, though given up", tt.name, i)
				}
			}
		}
		for i, w := range tt.waits {
			if w.cancel {
				continue
			}
			select {
			case err := <-done[i]:
				if !tt.early[i] || err != nil {
					t.Errorf("%s: wait %d acquired while %d held (%v)", tt.name, i, tt.held, err)
				}
				done[i] <- err // seen
			case <-time.After(50 * time.Millisecond):
				if tt.early[i] {
					t.Errorf("%s: wait %d still waiting while %d held", tt.name, i, tt.held)
				}
			}
		}
		b.release(tt.held)
		for i, w := range tt.waits {
			if w.cancel {
				continue
			}
			select {
			case err := <-done[i]:
				if err != nil {
					t.Errorf("%s: wait %d: %v", tt.name, i, err)
				}
			case <-time.After(time.Second):
				t.Errorf("%s: wait %d still waiting with nothing held", tt.name, i)
			}
		}
		for _, c := range cancels {
			c()
		}
	}
}
