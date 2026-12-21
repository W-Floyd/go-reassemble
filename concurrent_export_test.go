package reassemble

import "time"

// SetCheckpointEvery sets how often a batch commits what it has stored so far, and returns
// what restores it.
func SetCheckpointEvery(d time.Duration) (restore func()) {
	old := checkpointEvery
	checkpointEvery = d
	return func() { checkpointEvery = old }
}

// SetAnchorChunk sets the most anchor keys pack writes between commits, and returns what
// restores it.
func SetAnchorChunk(n int) (restore func()) {
	old := anchorChunk
	anchorChunk = n
	return func() { anchorChunk = old }
}
