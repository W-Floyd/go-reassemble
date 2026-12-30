package reassemble

import "testing"

// TestFinishFirstGate: the gate is open while no ingest runs, or while files are to be finished first.
func TestFinishFirstGate(t *testing.T) {
	a := &Archive{archive: &archive{}}
	var done, done2 func()
	for _, tt := range []struct {
		name string
		do   func()
		open bool
	}{
		{"an ingest", func() { a.gateStart() }, false},
		{"one to finish", func() { done = a.FinishFirst() }, true},
		{"another ingest", func() { a.gateStart() }, true},
		{"another to finish", func() { done2 = a.FinishFirst() }, true},
		{"one finished, said twice", func() { done(); done() }, true},
		{"both finished", func() { done2() }, false},
		{"an ingest ended", func() { a.gateIngestEnded() }, false},
		{"both ended", func() { a.gateIngestEnded() }, true},
		{"all let go", func() { a.gateRelease(); a.gateRelease() }, true},
		{"to finish, before any ingest", func() { a.FinishFirst(); a.gateStart() }, true},
	} {
		tt.do()
		if a.gate == nil {
			continue
		}
		a.gate.mu.Lock()
		if a.gate.opened != tt.open {
			t.Errorf("%s: open %v, want %v", tt.name, a.gate.opened, tt.open)
		}
		a.gate.mu.Unlock()
	}
	a.gateRelease()
}
