// multibuffer measures MD5 over many streams at once: the stdlib one stream a goroutine,
// against github.com/minio/md5-simd, which hashes independent streams in SIMD lanes (8 with
// AVX2, 16 with AVX-512). The alias step hashes many objects at once, so it can feed lanes.
package main

import (
	"crypto/md5"
	"fmt"
	"hash"
	"runtime"
	"sync"
	"time"

	md5simd "github.com/minio/md5-simd"
)

const perStream = 256 << 20

func run(name string, streams, servers int, mk func(i int) hash.Hash) {
	buf := make([]byte, 1<<20)
	for i := range buf {
		buf[i] = byte(i * 13)
	}
	t0 := time.Now()
	var wg sync.WaitGroup
	for s := 0; s < streams; s++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := mk(s)
			for n := 0; n < perStream; n += len(buf) {
				h.Write(buf)
			}
			h.Sum(nil)
		}()
	}
	wg.Wait()
	el := time.Since(t0).Seconds()
	total := float64(perStream) * float64(streams)
	fmt.Printf("  %-34s %3d streams: %7.0f MB/s total, %5.0f MB/s a stream, %5.1f CPU-s/GB\n",
		name, streams, total/el/1e6, float64(perStream)/el/1e6, cpuPerGB(el, total))
}

// cpuPerGB is wall time over bytes, scaled to a GB: comparable only between runs at one
// stream count, as both use every core they are given.
func cpuPerGB(el, total float64) float64 { return el / (total / 1e9) }

func main() {
	fmt.Printf("%s/%s, %d CPUs, %s\n", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.Version())
	for _, streams := range []int{8, 32, 64} {
		run("crypto/md5, a goroutine a stream", streams, 0, func(int) hash.Hash { return md5.New() })
		// One server drives one core's lanes; enough servers for the streams, 8 to a server.
		n := max(1, streams/8)
		servers := make([]md5simd.Server, n)
		for i := range servers {
			servers[i] = md5simd.NewServer()
		}
		run(fmt.Sprintf("md5-simd, %d servers", n), streams, n, func(i int) hash.Hash { return servers[i%n].NewHash() })
		for _, s := range servers {
			s.Close()
		}
	}
}
