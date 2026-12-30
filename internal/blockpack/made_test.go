package blockpack

import (
	"fmt"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// TestMade lays out 100 bytes of input 1 as they are, a block of 300 of 2 and 100 of 3 in 200, and
// 50 of 1.
func TestMade(t *testing.T) {
	var p Plan
	p.Copy(reassemble.Segment{Input: 1, Len: 100})
	p.Block(200, 0, reassemble.Segment{Input: 2, Len: 300}, reassemble.Segment{Input: 3, Len: 100})
	p.Copy(reassemble.Segment{Input: 1, Off: 100, Len: 50})
	for _, tt := range []struct {
		first, last int // pieces
		off, n      int64
		want        []string
	}{
		{0, 3, 0, 350, []string{"1:100", "2:150", "3:50", "1:50"}},
		{0, 2, 40, 100, []string{"1:60", "2:40"}},
		{1, 3, 260, 60, []string{"3:40", "1:20"}},
		{1, 2, 120, 10, []string{"2:10"}},
	} {
		var got []string
		for in, n := range made(p.pieces[tt.first:tt.last], p.segs[p.pieces[tt.first].seg:], tt.off, tt.n) {
			got = append(got, fmt.Sprintf("%d:%d", in, n))
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("[%d, +%d) is made of %q, want %q", tt.off, tt.n, got, tt.want)
		}
	}
}
