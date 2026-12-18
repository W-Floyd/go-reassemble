package main

import "testing"

// TestParse reads each kind of line pack logs for a pair, as JSON Lines carry it.
func TestParse(t *testing.T) {
	const id = "ad25c2f538fcc6612958cb0905960c12d8c3a2200303b20bd00fca54229f3fd8"
	tests := []struct {
		line string
		want pair
		ok   bool
	}{
		{id + " app/bin/tool: delta of 52 bytes against " + id + " (sim ?, at its path, anchors 8/10; alone 104) in 0.5s (diff 0.2s, anchors 0.01s, budget 3 MiB)",
			pair{8, 10, "delta", 0.5, 0.5, 0.2, 0.01, 52, true, false, false, 0}, true},
		{id + " app/bin/tool: delta of 52 bytes against " + id + " (sim 0.9, at its path, also by bands and anchors, anchors 8/10; alone 104) in 0.5s (diff 0.2s, anchors 0.01s, budget 3 MiB)",
			pair{8, 10, "delta", 0.5, 0.5, 0.2, 0.01, 52, true, true, true, 0}, true},
		{id + " x: delta of 52 bytes against " + id + " (sim 0.000, by anchors, anchors 8/10; alone 104) in 0.5s (diff 0.2s, anchors 0.01s, budget 3 MiB)",
			pair{8, 10, "delta", 0.5, 0.5, 0.2, 0.01, 52, false, false, true, 0}, true},
		{`{"msg":"` + id + ` x: no delta: 70037 bytes against ` + id + ` (sim 0.039, at its path, anchors 0/14), alone 70012 in 1.5s (diff 1.0s, anchors 0.02s, budget 3 MiB)"}`,
			pair{0, 14, "no delta", 70037.0 / 70012, 1.5, 1.0, 0.02, 0, true, false, false, 0}, true},
		{id + " big: no delta: probe against " + id + " (sim 0.5, anchors 30/100) kept 0.90 of its slices alone in 2.0s (diff 1.5s, anchors 0.10s, budget 9 MiB)",
			pair{30, 100, "probed out", -1, 2.0, 1.5, 0.10, 0, false, false, false, 0}, true},
		{id + " : no delta: base " + id + " (sim 0.039, at its path, anchors 32/376) holds under 0.30 of its anchors in 0.0s (diff 0.0s, anchors 0.03s, budget 181 MiB)",
			pair{32, 376, "cut", -1, 0.0, 0.0, 0.03, 0, true, false, false, 0}, true},
		{id + " : no delta: base " + id + " (sim 0.000, anchors 0.003) holds under 0.30 of its anchors, by its signature",
			pair{outcome: "cut", ratio: -1, share0: 0.003}, true},
		{id + " : no delta: bases too dissimilar (at most 0.000)", pair{}, false},
	}
	for _, tt := range tests {
		got, ok := parse(tt.line)
		if ok != tt.ok || got != tt.want {
			t.Errorf("%.60s…: %+v, %v; want %+v, %v", tt.line, got, ok, tt.want, tt.ok)
		}
	}
}
