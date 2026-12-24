//go:build cgo

package deflate

import (
	"math/rand/v2"
	"testing"
)

// TestLeadFor checks the search against a scan of every checkpoint, which it replaced.
func TestLeadFor(t *testing.T) {
	const lead = 4 << 20
	scan := func(cps []checkpoint, c checkpoint) checkpoint {
		l := cps[0]
		for _, b := range cps {
			if b.Plain <= c.Plain && int64(c.Plain-b.Plain) >= lead {
				l = b
			}
		}
		return l
	}
	r := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		cps := make([]checkpoint, 1+r.IntN(50))
		var plain uint64
		for i := range cps {
			plain += uint64(r.IntN(3)) * uint64(r.Int64N(2*lead)) // repeats, and gaps past the lead
			cps[i] = checkpoint{Bit: uint64(i), Plain: plain}
		}
		for i := range cps {
			if got, want := leadFor(cps[:i+1], cps[i], lead), scan(cps[:i+1], cps[i]); got != want {
				t.Fatalf("lead of %v in %v: %v, want %v", cps[i], cps[:i+1], got, want)
			}
		}
	}
}
