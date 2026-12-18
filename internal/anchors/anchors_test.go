package anchors

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"testing"
)

func text(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 1))
	b := make([]byte, n)
	for i := range b {
		b[i] = "abcdefghij \n"[r.IntN(12)]
	}
	return b
}

// TestPoints: content anchors at the same points, with the same keys, wherever it sits, and
// the points never change (stored keys would depend on them).
func TestPoints(t *testing.T) {
	body := text(1, 1<<20)
	tests := []struct {
		name   string
		b      []byte
		shared float64 // at least this share of body's keys found in b
	}{
		{"itself", body, 1},
		{"shifted by a prefix", append(text(2, 12345), body...), 0.99},
		{"a byte changed every 64 KiB", edit(body, 64<<10), 0.9},
		{"unrelated", text(3, 1<<20), 0},
	}
	base := Keys(body)
	for _, tt := range tests {
		shared, total := Shared(Keys(tt.b), base)
		got := float64(shared) / float64(total)
		if got < tt.shared || tt.shared == 0 && shared != 0 {
			t.Errorf("%s: %d of %d keys shared, want at least %.2f", tt.name, shared, total, tt.shared)
		}
	}
	offs, keys := Points(body)
	if n := len(body) / len(offs); n < 6<<10 || n > 12<<10 {
		t.Errorf("an anchor every %d bytes, want about 9 KB", n)
	}
	h := sha256.New()
	for i := range offs {
		binary.Write(h, binary.LittleEndian, [2]uint64{uint64(offs[i]), keys[i]})
	}
	if got := fmt.Sprintf("%x", h.Sum(nil)[:8]); got != pinned {
		t.Errorf("points changed: %s, pinned %s", got, pinned)
	}
	if o, _ := Points(bytes.Repeat([]byte{0}, 1<<20)); len(o) > (1<<20)/Key {
		t.Errorf("%d anchors in a run of zeros, closer than Key", len(o))
	}
}

const pinned = "62e5d53bf558f4ab"

func edit(b []byte, every int) []byte {
	c := bytes.Clone(b)
	for i := every / 2; i < len(c); i += every {
		c[i] ^= 0xff
	}
	return c
}
