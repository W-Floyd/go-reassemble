package gzip

// SetSpeculateAbove sets speculateAbove for a test, returning a func that restores it.
func SetSpeculateAbove(n int64) func() {
	old := speculateAbove
	speculateAbove = n
	return func() { speculateAbove = old }
}

// GuessesHeld is how many guessed streams have been confirmed.
func GuessesHeld() int64 { return guessesHeld.Load() }

// Scans is how many streams have been decoded only for their length.
func Scans() int64 { return scans.Load() }
