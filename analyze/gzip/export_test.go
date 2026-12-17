package gzip

// SetSpeculateAbove sets speculateAbove for a test, returning a func that restores it.
func SetSpeculateAbove(n int64) func() {
	old := speculateAbove
	speculateAbove = n
	return func() { speculateAbove = old }
}

// GuessesHeld is how many guessed streams guessHolds has confirmed.
func GuessesHeld() int64 { return guessesHeld.Load() }
