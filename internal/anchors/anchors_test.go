package anchors

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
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

// TestPoints: content anchors at the same points, with the same keys, wherever it sits and
// through a few changed bytes; and the points never change (stored keys would depend on them).
func TestPoints(t *testing.T) {
	body := text(1, 1<<20)
	tests := []struct {
		name   string
		b      []byte
		shared float64 // at least this share of b's keys found in body's (0: none; -1: any)
		points int     // exactly this many points, or 0 for any
	}{
		{"itself", body, 1, 0},
		{"shifted by a prefix", append(text(2, 12345), body...), 0.99, 0},
		{"a byte changed every 64 KiB", edit(body, 64<<10), 0.9, 0},
		{"a byte changed every 4 KiB", edit(body, 4<<10), 0.6, 0},
		{"shorter than a window: its least span", body[:10<<10], -1, 1},
		{"unrelated", text(3, 1<<20), 0, 0},
	}
	base := Keys(body)
	for _, tt := range tests {
		shared, total := Shared(base, Keys(tt.b))
		got := float64(shared) / float64(total)
		if tt.shared >= 0 && (got < tt.shared || tt.shared == 0 && shared != 0) {
			t.Errorf("%s: %d of %d keys shared, want at least %.2f", tt.name, shared, total, tt.shared)
		}
		if o, _ := Points(tt.b); tt.points != 0 && len(o) != tt.points {
			t.Errorf("%s: %d points, want %d", tt.name, len(o), tt.points)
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

const pinned = "c3a986b7b9e3b321"

func edit(b []byte, every int) []byte {
	c := bytes.Clone(b)
	for i := every / 2; i < len(c); i += every {
		c[i] ^= 0xff
	}
	return c
}

func BenchmarkPoints(b *testing.B) {
	data := text(4, 64<<20)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		Points(data)
	}
}

// TestEncode: points come back as written, and Stream finds Points' whatever the writes'
// sizes.
func TestEncode(t *testing.T) {
	body := text(5, 3<<20)
	offs, keys := Points(body)
	if len(offs) < 100 {
		t.Fatalf("%d points", len(offs))
	}
	for _, piece := range []int{1, 7, 4096, 1 << 20} {
		s := new(Stream)
		for b := body; len(b) > 0; b = b[min(piece, len(b)):] {
			s.Write(b[:min(piece, len(b))])
		}
		so, sk := s.Finish()
		if !slices.Equal(so, offs) || !slices.Equal(sk, keys) {
			t.Errorf("written %d bytes at a time: %d points, not Points' %d", piece, len(so), len(offs))
		}
	}
	for _, tt := range []struct {
		name string
		offs []int
		keys []uint64
	}{{"none", nil, nil}, {"the text's", offs, keys}} {
		b := Encode(tt.offs, tt.keys)
		o, k, err := Decode(b)
		if err != nil || !slices.Equal(o, tt.offs) || !slices.Equal(k, tt.keys) {
			t.Errorf("%s: decoded %d points, %v", tt.name, len(o), err)
		}
		if _, _, err := Decode(b[:len(b)-1]); len(b) > 1 && err == nil {
			t.Errorf("%s: a truncated encoding decodes", tt.name)
		}
	}
	if per := float64(len(Encode(offs, keys))) / float64(len(body)); per > 0.002 {
		t.Errorf("anchors take %.4f of the bytes, want under 0.002", per)
	}
}

// TestSample: a sample is at most about max keys, those an object of more keys keeps are
// among those one of fewer keeps, and kept keys times scale estimate the keys shared.
func TestSample(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	all := make([]uint64, 1<<16)
	for i := range all {
		all[i] = r.Uint64()
	}
	var prev []uint64
	prevN := 0
	for _, n := range []int{100, 1 << 10, 1 << 12, 1 << 16} {
		kept, scale := Sample(all[:n], 256)
		if len(kept) > 2*256 || n <= 256 && (scale != 1 || len(kept) != n) {
			t.Errorf("%d keys: %d kept at scale %d", n, len(kept), scale)
		}
		if est := len(kept) * scale; est < n/2 || est > 2*n {
			t.Errorf("%d keys: %d kept at scale %d", n, len(kept), scale)
		}
		for _, k := range kept {
			if slices.Contains(all[:prevN], k) && !slices.Contains(prev, k) {
				t.Fatalf("%d keys: %x kept, dropped from a smaller object's sample", n, k)
			}
		}
		prev, prevN = kept, n
	}
}
