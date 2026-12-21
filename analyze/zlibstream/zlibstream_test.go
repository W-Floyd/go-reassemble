package zlibstream

import (
	"bytes"
	"compress/zlib"
	"math/rand/v2"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
)

func compress(b []byte, level int) []byte {
	var out bytes.Buffer
	w, _ := zlib.NewWriterLevel(&out, level)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

// TestSniff takes heads whose stream inflates as far as they go, and refuses a valid header
// over bytes that do not.
func TestSniff(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	text := bytes.Repeat([]byte("a zlib stream of some text, "), 4000)
	z := compress(text, zlib.BestCompression)
	badSum := bytes.Clone(z)
	badSum[len(badSum)-1] ^= 1
	tests := []struct {
		name string
		head []byte
		size int64
		hint reassemble.Hint
		want bool
	}{
		{"whole stream", z, int64(len(z)), reassemble.Hint{}, true},
		{"head of a longer stream", z[:200], int64(len(z)), reassemble.Hint{}, true},
		{"streams back to back", append(compress(text[:100], 1), compress(text[:50], 1)...), 400, reassemble.Hint{}, true},
		{"its checksum wrong", badSum, int64(len(badSum)), reassemble.Hint{}, false},
		{"cut short, the file too", z[:200], 200, reassemble.Hint{}, false},
		{"a raw deflate stream", z, int64(len(z)), reassemble.Hint{Kind: deflate.Kind}, false},
		{"too short", z[:6], 6, reassemble.Hint{}, false},
	}
	for _, tt := range tests {
		if got := (Analyzer{}).Sniff(tt.head, tt.size, tt.hint); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
	// A valid header over random bytes, as a wrong AES key's plaintext may start: the header
	// check alone took all of these. Only a stored block's length and its complement agreeing
	// by chance passes, one head in 2^19: its bytes are then a stream's, as at level 0.
	taken := 0
	for range 20000 {
		head := make([]byte, 4096)
		for i := range head {
			head[i] = byte(r.Uint32())
		}
		head[0], head[1] = 0x78, 0xda
		if (Analyzer{}).Sniff(head, 1<<20, reassemble.Hint{}) {
			taken++
		}
	}
	if taken > 2 {
		t.Errorf("%d of 20000 random heads after a valid header taken", taken)
	}
}

// TestConfirm inflates every stream to the end of the file, each to its checksum.
func TestConfirm(t *testing.T) {
	text := bytes.Repeat([]byte("a zlib stream of some text, "), 4000)
	one := compress(text, zlib.BestCompression)
	two := append(compress(text[:5000], 1), compress(text[5000:], 9)...)
	badSum := bytes.Clone(one)
	badSum[len(badSum)-1] ^= 1
	tests := []struct {
		name string
		b    []byte
		want bool
	}{
		{"one stream", one, true},
		{"two back to back", two, true},
		{"its checksum wrong", badSum, false},
		{"bytes after it", append(bytes.Clone(one), 0, 0), false},
		{"cut short", one[:len(one)/2], false},
		{"a level 0 stream", compress(text, zlib.NoCompression), true},
	}
	for _, tt := range tests {
		if got := (Analyzer{}).Confirm(bytes.NewReader(tt.b), int64(len(tt.b))); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}
