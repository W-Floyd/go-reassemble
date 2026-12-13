// hashspeed measures single-stream and many-core throughput of the hashes ingest could use.
package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"fmt"
	"hash"
	"os"
	"runtime"
	"sync"
	"time"

	zblake3 "github.com/zeebo/blake3"
	lblake3 "lukechampine.com/blake3"
)

const size = 1 << 30 // 1 GiB per measurement

func measure(name string, mk func() hash.Hash, buf []byte, streams int) {
	t0 := time.Now()
	var wg sync.WaitGroup
	for s := 0; s < streams; s++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := mk()
			for n := 0; n < size; n += len(buf) {
				h.Write(buf)
			}
			h.Sum(nil)
		}()
	}
	wg.Wait()
	el := time.Since(t0).Seconds()
	fmt.Printf("%-22s %2d stream(s): %7.0f MB/s each, %8.0f MB/s total\n", name, streams, float64(size)/el/1e6, float64(size)*float64(streams)/el/1e6)
}

func main() {
	buf := make([]byte, 1<<20)
	for i := range buf {
		buf[i] = byte(i * 7)
	}
	fmt.Printf("%s/%s, %d CPUs, %s\n", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.Version())
	hashes := []struct {
		name string
		mk   func() hash.Hash
	}{
		{"sha256", sha256.New},
		{"sha1", sha1.New},
		{"md5", md5.New},
		{"blake3 (zeebo)", func() hash.Hash { return zblake3.New() }},
		{"blake3 (lukechampine)", func() hash.Hash { return lblake3.New(32, nil) }},
	}
	streams := []int{1, runtime.NumCPU() / 2}
	if len(os.Args) > 1 {
		streams = []int{1}
	}
	for _, s := range streams {
		for _, h := range hashes {
			measure(h.name, h.mk, buf, s)
		}
	}
}
