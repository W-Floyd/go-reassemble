package reassemble

import (
	"io"
	"math"
	"testing"
)

// TestInlineInputOpenRange checks the clamp: a range's length is cut to the input's end
// without summing off+n, which wraps for n near MaxInt64 and panics on the slice bounds.
func TestInlineInputOpenRange(t *testing.T) {
	b := inlineInput([]byte("0123456789"))
	tests := []struct {
		off, n int64
		want   string
	}{
		{0, 3, "012"},
		{4, 3, "456"},
		{9, 1, "9"},
		{9, math.MaxInt64, "9"},
		{0, math.MaxInt64, "0123456789"},
		{10, 5, ""}, // at the end
		{20, 5, ""}, // past the end
		{0, 0, ""},
	}
	for _, tt := range tests {
		r, err := b.OpenRange(tt.off, tt.n)
		if err != nil {
			t.Errorf("[%d, +%d): %v", tt.off, tt.n, err)
			continue
		}
		got, err := io.ReadAll(r)
		if err != nil {
			t.Errorf("[%d, +%d): reading: %v", tt.off, tt.n, err)
			continue
		}
		r.Close()
		if string(got) != tt.want {
			t.Errorf("[%d, +%d): got %q, want %q", tt.off, tt.n, got, tt.want)
		}
	}
	for _, tt := range [][2]int64{{-1, 5}, {5, -1}} {
		if _, err := b.OpenRange(tt[0], tt[1]); err == nil {
			t.Errorf("[%d, +%d): no error, want one", tt[0], tt[1])
		}
	}
}
