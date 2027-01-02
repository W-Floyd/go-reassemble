package celzx

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"testing"
)

func text(n int) []byte {
	r := rand.New(rand.NewPCG(1, 2))
	words := []string{"kernel ", "section ", "\xe8\x10\x00\x00\x00", "\xe8\xf0\xff\xff\xff", "module", "\x00\x00\x00\x00", "\n"}
	var b []byte
	for len(b) < n {
		b = append(b, words[r.IntN(len(words))]...)
		b = append(b, byte(r.Uint32()))
	}
	return b[:n]
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{1}).Read(b)
	return b
}

func TestSplit(t *testing.T) {
	for _, tt := range []struct {
		name  string
		plain []byte
		align bool
	}{
		{"verbatim", text(10_000), false},
		{"aligned", text(10_000), true},
		{"whole blocks", text(2 * blockLen), true},
		{"one symbol", bytes.Repeat([]byte{0}, 300), false},
		{"whole block stored", random(blockLen + 500), true},
		{"last block stored", text(blockLen + 1), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			z := Pack(tt.plain, tt.align)
			plain, record, err := Split(t.Context(), z)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(plain, tt.plain) {
				t.Error("another text")
			}
			if got, err := Join(t.Context(), plain, record); err != nil || !bytes.Equal(got, z) {
				t.Errorf("not rebuilt: %v", err)
			}
		})
	}
}

// TestHostile: what is not such a stream, or is cut or changed, is refused or rebuilds: no panic.
func TestHostile(t *testing.T) {
	z := Pack(text(6000), true)
	plain, record, err := Split(t.Context(), z)
	if err != nil {
		t.Fatal(err)
	}
	const workers = 8
	for w := range workers {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(3, uint64(w)))
			for n := w; n < len(z); n += workers {
				if _, _, err := Split(t.Context(), z[:n]); err == nil {
					t.Fatalf("cut to %d: taken", n)
				}
			}
			for range 3000 / workers {
				b := bytes.Clone(z)
				b[r.IntN(len(b))] ^= byte(1 + r.IntN(255))
				if p, rec, err := Split(t.Context(), b); err == nil {
					if got, err := Join(t.Context(), p, rec); err != nil || !bytes.Equal(got, b) {
						t.Fatal("taken, and not rebuilt")
					}
				}
				rec := bytes.Clone(record)
				rec[r.IntN(len(rec))] ^= byte(1 + r.IntN(255))
				Join(t.Context(), plain, rec)
				Join(t.Context(), plain[:r.IntN(len(plain))], record)
			}
		})
	}
}

// TestHuffman pins the code the encoder makes, ties and all.
func TestHuffman(t *testing.T) {
	for _, tt := range []struct {
		freq  []int
		limit int
		want  string
	}{
		{[]int{0, 0, 0}, 16, "000000"},
		{[]int{0, 0, 5}, 16, "010001"},
		{[]int{5, 0, 0}, 16, "010100"},
		{[]int{1, 1, 2, 4}, 16, "03030201"},
		{[]int{1, 1, 2, 4, 8, 16}, 3, "030303030202"},
	} {
		if got := hex.EncodeToString(huffman(tt.freq, tt.limit)); got != tt.want {
			t.Errorf("%v: %s, want %s", tt.freq, got, tt.want)
		}
	}
}
