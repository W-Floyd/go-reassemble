package reassemble

import "time"

// SetCheckpointEvery sets how often a batch commits what it has stored so far, and returns
// what restores it.
func SetCheckpointEvery(d time.Duration) (restore func()) {
	old := checkpointEvery
	checkpointEvery = d
	return func() { checkpointEvery = old }
}

// SetSignCommit sets how many objects pack signs between commits, and returns what restores
// it.
func SetSignCommit(n int) (restore func()) {
	old := signCommit
	signCommit = n
	return func() { signCommit = old }
}
