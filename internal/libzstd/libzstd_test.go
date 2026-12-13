package libzstd

import (
	"bytes"
	"io"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// TestDelta encodes targets against bases and decodes each with klauspost's decoder, as
// zstd-patch@1 builds: the bytes must come back, and a small edit must make a small delta.
func TestDelta(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	noise := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	base := noise(8 << 20)
	edited := slices.Clone(base)
	edited[len(edited)/2] ^= 0xff
	tests := []struct {
		name         string
		base, target []byte
		maxDelta     int // the delta may be at most this, or 0 for no bound; noise costs ~1.2 KB a MiB to match
	}{
		{"one edit", base, edited, 16 << 10},
		{"insertion", base, slices.Concat(base[:1<<20], []byte("inserted"), base[1<<20:]), 16 << 10},
		{"identical", base, slices.Clone(base), 16 << 10}, // its own buffer, as a target always is
		{"unrelated", base, noise(1 << 20), 0},
		{"no base", nil, base[:4096], 0},
		{"empty target", base, nil, 64},
		{"both empty", nil, nil, 64},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, workers := range []int{0, 4} {
				delta, wl, err := Delta(tt.base, tt.target, 3, workers)
				if err != nil {
					t.Fatal(err)
				}
				if tt.maxDelta > 0 && len(delta) > tt.maxDelta {
					t.Errorf("workers %d: delta of %d bytes, want at most %d", workers, len(delta), tt.maxDelta)
				}
				d, err := zstd.NewReader(bytes.NewReader(delta), zstd.WithDecoderConcurrency(1),
					zstd.WithDecoderMaxWindow(1<<wl), zstd.WithDecoderDictRaw(0, tt.base))
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(d)
				d.Close()
				if err != nil || !bytes.Equal(got, tt.target) {
					t.Fatalf("workers %d: decoded %d bytes (%v), want the %d of the target", workers, len(got), err, len(tt.target))
				}
			}
		})
	}
}
