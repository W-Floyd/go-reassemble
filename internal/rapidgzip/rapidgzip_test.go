package rapidgzip

import (
	"bytes"
	"io"
	"math/rand/v2"
	"testing"

	"github.com/klauspost/compress/flate"
)

// corpus is text-like bytes: words from a small vocabulary with random runs between, so
// deflate finds matches near and far, and literals.
func corpus(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, 1))
	words := make([][]byte, 500)
	for i := range words {
		w := make([]byte, 3+r.IntN(9))
		for j := range w {
			w[j] = byte('a' + r.IntN(26))
		}
		words[i] = w
	}
	var b bytes.Buffer
	for b.Len() < n {
		if r.IntN(50) == 0 {
			junk := make([]byte, r.IntN(4096))
			for i := range junk {
				junk[i] = byte(r.Uint32())
			}
			b.Write(junk)
		}
		b.Write(words[r.IntN(len(words))])
		b.WriteByte(' ')
	}
	return b.Bytes()[:n]
}

func deflate(t *testing.T, plain []byte, level int) []byte {
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, level)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plain)
	w.Close()
	return b.Bytes()
}

// The parallel decoder gives a deflate stream's plain text exactly, at any size and
// level, and its checkpoints are ascending boundaries inside the stream, the first at its
// start.
func TestDecode(t *testing.T) {
	for _, tt := range []struct {
		name  string
		size  int
		level int
		chunk int64
	}{
		{"empty", 0, 6, 0},
		{"small", 1000, 6, 0},
		{"stored", 3 << 20, flate.NoCompression, 64 << 10},
		{"level 1, many chunks", 24 << 20, 1, 256 << 10},
		{"level 6, many chunks", 24 << 20, 6, 256 << 10},
		{"level 9, many chunks", 16 << 20, 9, 256 << 10},
		{"huffman only", 8 << 20, flate.HuffmanOnly, 256 << 10},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plain := corpus(tt.size, uint64(tt.size)+1)
			stream := deflate(t, plain, tt.level)
			r, err := Open(bytes.NewReader(stream), int64(len(stream)), 4, tt.chunk)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plain) {
				t.Fatalf("decoded %d bytes, not the %d of plain text", len(got), len(plain))
			}
			cps := r.Checkpoints(nil)
			if tt.size > 0 && (len(cps) == 0 || cps[0] != (Checkpoint{})) {
				t.Errorf("checkpoints start %v", cps[:min(len(cps), 1)])
			}
			for i, c := range cps {
				if c.Bit >= uint64(len(stream))*8 || c.Plain > uint64(len(plain)) || i > 0 && (c.Bit <= cps[i-1].Bit || c.Plain < cps[i-1].Plain) {
					t.Fatalf("checkpoint %d %+v after %+v, stream %d bytes, plain %d", i, c, cps[max(i-1, 0)], len(stream), len(plain))
				}
			}
			if tt.chunk > 0 && len(stream) > 4*int(tt.chunk) && len(cps) < 4 {
				t.Errorf("%d checkpoints in a %d-byte stream of %d-byte chunks", len(cps), len(stream), tt.chunk)
			}
		})
	}
}
