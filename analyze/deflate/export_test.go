package deflate

// SetSplitAbove sets splitAbove for a test, returning a func that restores it.
func SetSplitAbove(n int64) func() {
	old := splitAbove
	splitAbove = n
	return func() { splitAbove = old }
}
