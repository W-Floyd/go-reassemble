package minhash

import (
	"math/rand/v2"
	"slices"
	"testing"
)

func noise(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func TestSimilarity(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	base, other := noise(r, 4<<20), noise(r, 4<<20)
	scattered := slices.Clone(base)
	for i := 0; i < len(scattered); i += 6 << 10 {
		scattered[i] ^= 0xff
	}
	tests := []struct {
		name     string
		target   []byte
		min, max float64
		bands    bool // shares a band key with base
	}{
		{"identical", base, 1, 1, true},
		{"1 byte edited every 6 KiB", scattered, 0.9, 1, true},
		{"insertion shifts the rest", slices.Concat(base[:1<<20], []byte("inserted"), base[1<<20:]), 0.95, 1, true},
		{"half shared", slices.Concat(base[:2<<20], other[:2<<20]), 0.22, 0.45, true},
		{"unrelated", other, 0, 0, false},
		{"too short", base[:window], 0, 0, false},
		{"empty", nil, 0, 0, false},
	}
	want := Sum(base)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Sum(tt.target)
			s := got.Similarity(&want)
			if s < tt.min || s > tt.max {
				t.Errorf("similarity %.3f, want %.2f to %.2f", s, tt.min, tt.max)
			}
			shared := 0
			wk := want.BandKeys()
			for _, k := range got.BandKeys() {
				if slices.Contains(wk, k) {
					shared++
				}
			}
			if tt.bands != (shared > 0) {
				t.Errorf("%d band keys shared", shared)
			}
			// Written in pieces of any size, the same signature.
			for _, piece := range []int{1, 63, 1000, 3 << 20} {
				h := New()
				for b := tt.target; len(b) > 0; {
					n := min(piece, len(b))
					h.Write(b[:n])
					b = b[n:]
				}
				if h.Sum() != got {
					t.Errorf("written %d bytes at a time: a different signature", piece)
				}
			}
			b, _ := got.MarshalBinary()
			var back Sig
			if err := back.UnmarshalBinary(b); err != nil || back != got {
				t.Errorf("round trip: %v", err)
			}
		})
	}
}

func BenchmarkSum(b *testing.B) {
	data := noise(rand.New(rand.NewPCG(1, 2)), 64<<20)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		Sum(data)
	}
}
