package reassemble

import (
	"math/bits"
	"sync"
)

// Buffer is n bytes of scratch, not zeroed, until free: ranges of the same objects read one
// after another each allocated and cleared their buffers anew, and the collections that
// churn caused were near half of a browse's CPU.
func Buffer(n int) (b []byte, free func()) {
	c := bufClass(n)
	if c < 0 {
		return make([]byte, n), func() {}
	}
	p := bufPools[c].Get().(*[]byte)
	return (*p)[:n], func() { bufPools[c].Put(p) }
}

const minBufLog, maxBufLog = 12, 24 // 4 KiB to 16 MiB

var bufPools [maxBufLog - minBufLog + 1]sync.Pool

func init() {
	for i := range bufPools {
		size := 1 << (minBufLog + i)
		bufPools[i].New = func() any { b := make([]byte, size); return &b }
	}
}

// bufClass is the pool for n bytes, -1 for none.
func bufClass(n int) int {
	if n <= 0 || n > 1<<maxBufLog {
		return -1
	}
	l := bits.Len(uint(n - 1))
	return max(l, minBufLog) - minBufLog
}
