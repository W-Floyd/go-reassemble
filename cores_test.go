package reassemble

import "testing"

func TestGateCores(t *testing.T) {
	for _, c := range []struct{ procs, physical, want int }{
		{40, 20, 20}, // SMT: siblings are not idle cores
		{8, 20, 8},   // GOMAXPROCS lower
		{10, 10, 10}, // no SMT
		{12, 0, 12},  // unknown
	} {
		if got := gateCores(c.procs, c.physical); got != c.want {
			t.Errorf("gateCores(%d, %d) = %d, want %d", c.procs, c.physical, got, c.want)
		}
	}
	if n := physicalCores(); n < 0 {
		t.Errorf("physicalCores() = %d", n)
	}
}
