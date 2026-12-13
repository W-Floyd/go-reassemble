package chunks

import (
	"math/rand/v2"
	"slices"
	"testing"
)

func TestShared(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	base := make([]byte, 4<<20)
	for i := range base {
		base[i] = byte(r.Uint32())
	}
	other := make([]byte, len(base))
	for i := range other {
		other[i] = byte(r.Uint32())
	}
	edited := slices.Clone(base)
	for k := 0; k < 50; k++ {
		edited[r.IntN(len(edited))] ^= 0xff
	}
	tests := []struct {
		name     string
		target   []byte
		min, max float64 // the fraction of target that must be found shared
	}{
		{"same", base, 1, 1},
		{"scattered edits", edited, 0.75, 1},
		{"insertion shifts the rest", slices.Concat(base[:1<<20], []byte("inserted"), base[1<<20:]), 0.98, 1},
		{"half", slices.Concat(base[:2<<20], other[:2<<20]), 0.45, 0.55},
		{"unrelated", other, 0, 0},
		{"empty", nil, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tc := Split(tt.target)
			shared := tc.Shared(base)
			got := float64(shared) / float64(max(len(tt.target), 1))
			if got < tt.min || got > tt.max {
				t.Errorf("shared %.3f, want %.2f to %.2f", got, tt.min, tt.max)
			}
			// A base written in pieces of any size is cut as it is whole.
			for _, piece := range []int{1, 1000, 32 << 10, 100 << 10, 3 << 20} {
				s := NewSet()
				for b := base; len(b) > 0; {
					n := min(piece, len(b))
					s.Write(b[:n])
					b = b[n:]
				}
				if got := tc.In(s); got != shared {
					t.Errorf("written %d bytes at a time: %d shared, want %d", piece, got, shared)
				}
			}
		})
	}
}

func BenchmarkSplit(b *testing.B) {
	r := rand.New(rand.NewPCG(1, 2))
	data := make([]byte, 64<<20)
	for i := range data {
		data[i] = byte(r.Uint32())
	}
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		Split(data)
	}
}
