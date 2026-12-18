package reassemble

// Renewing reports whether a's pin renewer is running.
func Renewing(a *Archive) bool {
	a.pins.rmu.Lock()
	defer a.pins.rmu.Unlock()
	return a.pins.running
}
