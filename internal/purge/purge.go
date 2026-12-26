// Package purge is the leave to destroy stored bytes, recipes and logged refs. Everything
// else moves them to trash. It is internal, and a test lists who may take it (Grant), so that
// a pass that deletes cannot destroy by mistake.
package purge

// Permit is Grant's: the zero Permit allows nothing.
type Permit struct{ granted bool }

// Grant gives leave to destroy what the caller has just proven is not needed.
func Grant() Permit { return Permit{true} }

// Check panics unless p was granted.
func (p Permit) Check() {
	if !p.granted {
		panic("purge: no permit to destroy")
	}
}
