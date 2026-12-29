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

// Batch is Archive.batch.
func (a *Archive) Batch(fn func(a *Archive) error) error { return a.batch(fn) }

func (a *Archive) MarkSynthetic(h Hash) error { return a.markSynthetic(h) }

func (a *Archive) FoundReal(h Hash) (bool, error) { return a.foundReal(h) }

func (a *Archive) SyntheticSet() (map[Hash]bool, error) { return a.syntheticSet() }

// WriterWaits is sent to while a's batch holds up another writer.
func (a *Archive) WriterWaits() <-chan struct{} { return a.store.(Yielder).Wanted() }
