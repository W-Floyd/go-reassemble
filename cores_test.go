package reassemble

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestGateCores(t *testing.T) {
	for _, c := range []struct{ procs, physical, want int }{
		{40, 20, 20}, // SMT: siblings are not idle cores
		{8, 20, 8},   // GOMAXPROCS lower
		{10, 10, 10}, // no SMT
		{12, 0, 12},  // unknown
	} {
		if got := gateCores(c.procs, c.physical); got != c.want {
			t.Errorf("gateCores(%d, %d) = %d, want %d", c.procs, c.physical, got, c.want)
		}
	}
	if n := physicalCores(); n < 0 {
		t.Errorf("physicalCores() = %d", n)
	}
}

// TestGateSays: a task says how much of what is under it waits for idle cores, and how much has some.
func TestGateSays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &Archive{archive: &archive{progressMin: 1 << 40}}
		a.tasks.sampling = true // no sampler, which would outlast the test
		ctx, k := a.withTask(t.Context(), "verify", "x", 100)
		defer k.End()
		g := &idleGate{since: time.Now()}
		g.cond = sync.NewCond(&g.mu)
		limit := func(n float64) { g.mu.Lock(); g.limit = n; g.cond.Broadcast(); g.mu.Unlock() }
		says := func(when string, waits, holds int, since time.Duration) {
			t.Helper()
			synctest.Wait()
			if s := k.status(time.Now()); s.gateWaits != waits || s.gateHolds != holds || s.gateFor != since {
				t.Errorf("%s: %d wait, %d have cores, for %v; want %d, %d, %v", when, s.gateWaits, s.gateHolds, s.gateFor, waits, holds, since)
			}
		}
		stopped, stop := context.WithCancel(ctx)
		go g.acquire(stopped, 1)
		synctest.Wait()
		time.Sleep(time.Second)
		go g.acquire(ctx, 1)
		says("two wait", 2, 0, time.Second)
		stop()
		limit(0)
		says("one gave up", 1, 0, 0)
		time.Sleep(time.Second)
		limit(1)
		says("one let in", 0, 1, 0)
		go g.acquireUpTo(ctx, 4)
		time.Sleep(time.Second)
		says("another waits", 1, 1, time.Second)
		g.release(ctx, 1)
		says("that let in", 0, 1, 0)
		g.release(ctx, 1)
		says("done", 0, 0, 0)
	})
}
