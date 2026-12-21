//go:build linux

package mimalloc

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

// rss is the process's resident memory, from /proc.
func rss(t *testing.T) int64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(b))
	pages, _ := strconv.ParseInt(f[1], 10, 64)
	return pages * int64(os.Getpagesize())
}

// TestPurge allocates on threads that then sit idle, as cgo's do once their stream is done,
// frees it on them or on others, and wants the RSS back within a tenth of what was allocated
// by a few purges, the threads still idle.
func TestPurge(t *testing.T) {
	const threads, each = 16, 64 << 20
	tests := []struct {
		name  string
		block int
		cross bool // freed on another thread than the one that allocated it
	}{
		{"1 MiB blocks, freed where allocated", 1 << 20, false},
		{"1 MiB blocks, freed elsewhere", 1 << 20, true},
		{"64 KiB blocks, freed where allocated", 64 << 10, false},
		{"64 KiB blocks, freed elsewhere", 64 << 10, true},
	}
	// Against the RSS before any row: a row's own start may hold what the last one left.
	start := rss(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blocks := make([][]unsafe.Pointer, threads)
			idle := make(chan struct{})
			var allocated, freed sync.WaitGroup
			// Each thread allocates, then frees its own blocks or its neighbour's, then idles.
			freeing := make([]chan []unsafe.Pointer, threads)
			for i := range freeing {
				freeing[i] = make(chan []unsafe.Pointer, 1)
			}
			allocated.Add(threads)
			freed.Add(threads)
			for i := range threads {
				go func() {
					runtime.LockOSThread()
					defer runtime.UnlockOSThread()
					for range each / tt.block {
						blocks[i] = append(blocks[i], touched(tt.block))
					}
					allocated.Done()
					for _, p := range <-freeing[i] {
						free(p)
					}
					freed.Done()
					<-idle
				}()
			}
			allocated.Wait()
			peak := rss(t)
			for i := range threads {
				from := i
				if tt.cross {
					from = (i + 1) % threads
				}
				freeing[i] <- blocks[from]
			}
			freed.Wait()
			time.Sleep(3 * PurgeEvery)
			after := rss(t)
			close(idle)
			t.Logf("RSS %d MiB at the start, %d MiB allocated, %d MiB after free", start>>20, peak>>20, after>>20)
			if left := after - start; left > threads*each/10 {
				t.Errorf("%d MiB still resident of %d MiB freed", left>>20, threads*each>>20)
			}
		})
	}
}
