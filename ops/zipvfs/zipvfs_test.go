package zipvfs

import "testing"

// held is the most image bytes compressing pages in page order holds before their slots.
func TestHeld(t *testing.T) {
	img := func(pg, n int64) Piece { return Piece{Page: pg, Len: n} }
	for _, tt := range []struct {
		name string
		ps   []Piece
		want int64
	}{
		{"in page order", []Piece{{Len: 9}, img(1, 10), img(2, 20), img(3, 30)}, 30},
		{"last page first", []Piece{img(3, 30), img(2, 20), img(1, 10)}, 60},
		{"one swap", []Piece{img(2, 20), img(1, 10), {Len: 5}, img(3, 30)}, 30},
		{"raw pages skipped", []Piece{img(4, 40), {Len: 7}, img(1, 10)}, 50},
		{"none", []Piece{{Len: 9}}, 0},
	} {
		if got := held(tt.ps); got != tt.want {
			t.Errorf("%s: held %d, want %d", tt.name, got, tt.want)
		}
	}
}
