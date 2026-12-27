package preflate

import (
	"bytes"
	"compress/flate"
	"io"
	"math/rand/v2"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestMemoryBounded: analyzers at once hold what SetMemory allows, by preflate-rs's own count
// of its allocations, however many goroutines want one; with room for all, they hold more.
func TestMemoryBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("analyzes 8 streams of 32 MiB")
	}
	r := rand.New(rand.NewPCG(5, 6))
	words := make([][]byte, 4096)
	for i := range words {
		w := make([]byte, 3+r.IntN(8))
		for j := range w {
			w[j] = 'a' + byte(r.IntN(26))
		}
		words[i] = w
	}
	var plain bytes.Buffer
	for plain.Len() < 32<<20 {
		plain.Write(words[r.IntN(len(words))])
		plain.WriteByte(' ')
	}
	var comp bytes.Buffer
	w, _ := flate.NewWriter(&comp, 6)
	w.Write(plain.Bytes())
	w.Close()
	const streams = 8
	each := cost(ChunkPlain, true, -1)
	var unbounded int64
	for _, tc := range []struct {
		name   string
		memory int64
	}{
		{"room for all", streams * each},
		{"room for 2", 2 * each},
	} {
		defer SetMemory(DefaultMemory)
		SetMemory(tc.memory)
		base := Native()
		var peak, charged atomic.Int64
		raise := func(a *atomic.Int64, v int64) {
			for p := a.Load(); v > p && !a.CompareAndSwap(p, v); p = a.Load() {
			}
		}
		stop := make(chan struct{})
		sampled := make(chan struct{})
		go func() {
			defer close(sampled)
			for {
				select {
				case <-stop:
					return
				case <-time.After(time.Millisecond):
				}
				raise(&peak, Native()-base)
				raise(&charged, Charged())
			}
		}()
		var wg sync.WaitGroup
		for range streams {
			wg.Go(func() {
				a := NewAnalyzer(true, false)
				defer a.Free()
				var frames bytes.Buffer
				if _, done, err := a.Range(bytes.NewReader(comp.Bytes()), int64(comp.Len()), 0, -1, 0, &frames, io.Discard, nil); err != nil || !done {
					t.Errorf("%s: done %v, %v", tc.name, done, err)
				}
				if err := a.Finish(); err != nil {
					t.Errorf("%s: %v", tc.name, err)
				}
			})
		}
		wg.Wait()
		close(stop)
		<-sampled
		got := peak.Load()
		t.Logf("%s: native peak %d MiB, charged at most %d MiB, budget %d MiB", tc.name, got>>20, charged.Load()>>20, tc.memory>>20)
		if charged.Load() > tc.memory {
			t.Errorf("%s: charged %d, over %d", tc.name, charged.Load(), tc.memory)
		}
		if got > tc.memory {
			t.Errorf("%s: preflate-rs held %d bytes at once, over %d", tc.name, got, tc.memory)
		}
		if unbounded == 0 {
			unbounded = got
		} else if got*2 > unbounded && runtime.GOMAXPROCS(0) >= streams { // fewer cores hold less even with room
			t.Errorf("%s: held %d bytes, against %d with room for all", tc.name, got, unbounded)
		}
	}
}
