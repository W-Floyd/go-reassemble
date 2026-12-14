package gzip

// SetSpeculateAbove sets speculateAbove for a test, returning a func that restores it.
func SetSpeculateAbove(n int64) func() {
	old := speculateAbove
	speculateAbove = n
	return func() { speculateAbove = old }
}
