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
	values := slices.Clone(base)
	for i := 0; i < len(values); i += 50 {
		values[i]++
	}
	tests := []struct {
		name     string
		target   []byte
		min, max float64
		bands    bool    // shares a band key with base
		max64    float64 // the most the 64-byte windows alone may score, if not 0
	}{
		{"identical", base, 1, 1, true, 0},
		{"1 byte edited every 6 KiB", scattered, 0.9, 1, true, 0},
		{"insertion shifts the rest", slices.Concat(base[:1<<20], []byte("inserted"), base[1<<20:]), 0.95, 1, true, 0},
		{"half shared", slices.Concat(base[:2<<20], other[:2<<20]), 0.22, 0.45, true, 0},
		{"1 byte changed every 50", values, 0.1, 0.4, true, 0.01}, // every 64-byte window spoilt
		{"unrelated", other, 0, 0, false, 0},
		{"too short", base[:window32], 0, 0, false, 0},
		{"empty", nil, 0, 0, false, 0},
	}
	want := Sum(base)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Sum(tt.target)
			s := got.Similarity(&want)
			if s < tt.min || s > tt.max {
				t.Errorf("similarity %.3f, want %.2f to %.2f", s, tt.min, tt.max)
			}
			if s64 := got.W64.Similarity(&want.W64); tt.max64 > 0 && s64 > tt.max64 {
				t.Errorf("64-byte windows: similarity %.3f, want at most %.2f", s64, tt.max64)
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
			var back Sigs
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
