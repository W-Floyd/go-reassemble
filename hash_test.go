package reassemble

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"math/rand/v2"
	"testing"
)

// TestDigester checks the digests against the standard library's around the size where
// hashing moves to goroutines, written in pieces that straddle chunk boundaries.
func TestDigester(t *testing.T) {
	rnd := rand.New(rand.NewPCG(3, 4))
	data := make([]byte, 5*digestChunk+123)
	for i := range data {
		data[i] = byte(rnd.Uint32())
	}
	tests := []struct {
		name  string
		size  int
		piece int
	}{
		{"empty", 0, 1},
		{"small", 1000, 7},
		{"one chunk exactly", digestChunk, 32 << 10},
		{"just past one chunk", digestChunk + 1, 32 << 10},
		{"one write past the threshold", 3*digestChunk + 5, 3*digestChunk + 5},
		{"many chunks, odd pieces", len(data), 100_003},
		{"more chunks than in flight", len(data), 4096},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := data[:tt.size]
			d := NewDigester()
			for p := b; len(p) > 0; p = p[min(len(p), tt.piece):] {
				d.Write(p[:min(len(p), tt.piece)])
			}
			got := d.Sum()
			want := Digests{sha256.Sum256(b), sha1.Sum(b), md5.Sum(b), int64(len(b))}
			if got != want {
				t.Fatalf("got %+v, want %+v", got, want)
			}
			if again := d.Sum(); again != want {
				t.Fatalf("second Sum %+v", again)
			}
		})
	}
}

func BenchmarkDigester(b *testing.B) {
	buf := make([]byte, 32<<10)
	b.SetBytes(64 << 20)
	for b.Loop() {
		d := NewDigester()
		for range (64 << 20) / len(buf) {
			d.Write(buf)
		}
		d.Sum()
	}
}
