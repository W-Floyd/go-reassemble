package ndsc

import (
	"bytes"
	"encoding/hex"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func noise(seed uint64, n, symbols int) []byte {
	r := rand.New(rand.NewPCG(seed, 0))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.IntN(symbols))
	}
	return b
}

// TestEncode checks the encoder's choices against streams worked out by hand.
func TestEncode(t *testing.T) {
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ascii := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	far := noise(1, 4112, 256)
	for _, tt := range []struct {
		name, page string
		want       []byte
	}{
		{"empty", "", nil},
		{"literals", "abc", unhex("00 616263")},
		{"nothing matches the first byte", "abcabc", unhex("00 616263616263")},
		{"a match", "xabcabc", unhex("08 78616263 3000")},
		{"a match at a distance", "xabc-!abc", unhex("02 78616263 2d21 3002")},
		{"no run from the second byte", "aaaaa", unhex("20 6161 1000")},
		{"a run over a match as long", "xaaaaaaa", unhex("20 7861 1003")},
		{"a longer match a byte on", "xabc1bcdeabcde", unhex("00 7861626331626364 20 6561 4001")},
		{"16 literals", ascii[:16], unhex("00 4142434445464748 00 494a4b4c4d4e4f50")},
		{"17 literals", ascii[:17], unhex("80 0001 4142434445464748494a4b4c4d4e4f5051")},
		{"a match of 15", ascii[:16] + ascii[:16], unhex("c0 0001 4142434445464748494a4b4c4d4e4f5041 f001")},
		{"a match of 16", ascii[:17] + ascii[1:17], unhex("c0 0001 4142434445464748494a4b4c4d4e4f5051 2000 00")},
		{"a run of the most", strings.Repeat("a", 2+4098), unhex("20 6161 1fff")},
		{"a run of one over", strings.Repeat("a", 3+4098), unhex("20 6161 1fff 61")},
		{"the most literals, and one", string(far), slices.Concat(unhex("80 0fff"), far[:4111], far[4111:])},
	} {
		got := new(Encoder).Encode([]byte("+"), []byte(tt.page))
		if !bytes.Equal(got[1:], tt.want) {
			t.Errorf("%s: %x, want %x", tt.name, got[1:], tt.want)
		}
		if back, err := Decode([]byte("+"), tt.want, len(tt.page)); err != nil || string(back) != "+"+tt.page {
			t.Errorf("%s: decodes to %d bytes, %v", tt.name, len(back)-1, err)
		}
	}
}

// TestRoundTrip encodes pages of matches, runs and noise in one Encoder, each as if alone.
func TestRoundTrip(t *testing.T) {
	var e Encoder
	var src []byte
	var ends []int64
	var want [][]byte
	for i := range 60 {
		symbols := []int{1, 2, 3, 8, 40, 256}[i%6]
		page := noise(uint64(i), []int{65536, 0, 1, 2, 5000, 20000, 511}[i%7], symbols)
		for k := 0; k+9000 < len(page); k += 7001 { // repeats, some past the farthest match
			copy(page[k+4000+k%600:], page[k:k+k%700])
		}
		src, want = append(src, page...), append(want, new(Encoder).Encode(nil, page))
		ends = append(ends, int64(len(src)))
	}
	all, outs := e.EncodeEach([]byte("+"), src, ends)
	from, at := int64(1), int64(0)
	for i, end := range outs {
		img, page := all[from:end], src[at:ends[i]]
		if !bytes.Equal(img, want[i]) {
			t.Errorf("page %d: encoded after others it differs", i)
		}
		if back, err := Decode(nil, img, len(page)); err != nil || !bytes.Equal(back, page) {
			t.Errorf("page %d does not decode back: %v", i, err)
		}
		if len(page) > 0 {
			if _, err := Decode(nil, img, len(page)-1); err == nil {
				t.Errorf("page %d decodes past its limit", i)
			}
		}
		from, at = end, ends[i]
	}
}

// TestDecodeBad gives Decode what no encoder writes: it must fail, not read outside the page
// or make more than it may.
func TestDecodeBad(t *testing.T) {
	for _, tt := range []struct{ name, src string }{
		{"a token cut short", "\x80\x30"},
		{"a match before the page", "\x40a\x30\x00"},
		{"a run of nothing", "\x80\x10\x00"},
		{"a long match without its length", "\x40a\x20\x00"},
		{"literals cut short", "\x80\x00\x00abc"},
		{"a run past the limit", "\x40a\x1f\xff"},
		{"literals past the limit", "\x80\x00\x10" + strings.Repeat("a", 32)},
	} {
		if b, err := Decode([]byte("before it"), []byte(tt.src), 20); err == nil {
			t.Errorf("%s: decoded to %q", tt.name, b)
		}
	}
	for i := range 20000 {
		src := noise(uint64(i), 40, 256)
		if b, _ := Decode([]byte("+"), src, 100); len(b) > 101 {
			t.Fatalf("%x: %d bytes of at most 100", src, len(b)-1)
		}
	}
}
