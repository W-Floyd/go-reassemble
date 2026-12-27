package lzma

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"testing"
	"testing/iotest"
)

// sample is runs of noise and of text, by a generator Python can also write.
func sample() []byte {
	b := make([]byte, 300_000)
	x := uint32(1)
	for i := range b {
		x = (x*1103515245 + 12345) & 0x7fffffff
		if i>>10%3 == 0 {
			b[i] = byte(x >> 16)
		} else {
			b[i] = "partition image "[(i+int(x>>28))%16]
		}
	}
	return b
}

// TestEncoder: the wants are of Python's lzma module, over another build of liblzma.
func TestEncoder(t *testing.T) {
	small, large := Props{3, 0, 2, 1 << 16}, Props{0, 3, 1, 0x600000}
	plain := sample()
	defer SetWorkers(DefaultWorkers)
	for _, tt := range []struct {
		name string
		p    Props
		s    Settings
		want string
	}{
		{"bt4 64", small, Settings{Finder: "bt4", Nice: 64}, "02f476516cb765cbfab244d7e83620b6d1b1539fb59098a02355d47a0d858b0f"},
		{"bt4 64, large", large, Settings{Finder: "bt4", Nice: 64}, "eba783c88d7e6b9e2ccf8c6f7955e3cb104f5da317d907c9350819d6a96d2670"},
		{"bt4 273", small, Settings{Finder: "bt4", Nice: 273}, "c3acae070ce45e0a185272c66d5fc1247e3e282a45a96a97cd960a268a4bb0ea"},
		{"bt4 32, depth 7", large, Settings{Finder: "bt4", Nice: 32, Depth: 7}, "0c38498d8cceb2fd60655ef206547bafe60bca48768167771715310fdde5dcbe"},
		{"hc4 fast", small, Settings{Fast: true, Finder: "hc4", Nice: 128}, "9587f783786458ab86685abae27dd275167644f74f3200e14b85b559e5d1740a"},
		{"bt2 fast", large, Settings{Fast: true, Finder: "bt2", Nice: 48}, "515be240d81339906cd195c493551d8f8e58aabcec722ebc3215ffeabb94693e"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			var index []byte
			for _, n := range []int{0, 1, 2, 5} {
				SetWorkers(n)
				out.Reset()
				x, err := BuildIndex(t.Context(), tt.p, tt.s, bytes.NewReader(plain), 50_000, &out)
				if err != nil {
					t.Fatal(err)
				}
				if got := sha256.Sum256(out.Bytes()); hex.EncodeToString(got[:]) != tt.want {
					t.Errorf("%d workers: %d bytes, %x", n, out.Len(), got)
				}
				if n == 0 {
					index = x
				} else if !bytes.Equal(x, index) {
					t.Errorf("%d workers: another index than with none", n)
				}
			}
			size := int64(out.Len())
			out.WriteString("after")
			d, err := NewDecoder(iotest.OneByteReader(&out), tt.p)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(d)
			if err != nil || !bytes.Equal(got, plain) || d.Used() != size {
				t.Errorf("decodes to %d bytes (%v), using %d of %d", len(got), err, d.Used(), size)
			}
		})
	}
}

func TestParseProps(t *testing.T) {
	for _, tt := range []struct {
		in   []byte
		want Props
		ok   bool
	}{
		{[]byte{0x5d, 0, 0, 1, 0}, Props{3, 0, 2, 1 << 16}, true},
		{[]byte{0x48, 0, 0, 0x60, 0}, Props{0, 3, 1, 0x600000}, true},
		{[]byte{0x8b, 0, 0, 0, 8}, Props{4, 0, 3, 128 << 20}, true},
		{[]byte{0x05, 0, 0, 1, 0}, Props{}, false}, // lc 5
		{[]byte{0x20, 0, 0, 1, 0}, Props{}, false}, // lc 5, lp 3
		{[]byte{225, 0, 0, 1, 0}, Props{}, false},
		{[]byte{0x5d, 0xff, 0x0f, 0, 0}, Props{}, false},
		{[]byte{0x5d, 1, 0, 0, 0x10}, Props{}, false},
		{[]byte{0x5d, 0, 0, 1}, Props{}, false},
	} {
		got, err := ParseProps(tt.in)
		if (err == nil) != tt.ok || tt.ok && got != tt.want {
			t.Errorf("% x: %+v, %v", tt.in, got, err)
		}
	}
}
