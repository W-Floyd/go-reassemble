package reassemble

// Journal is where a long analysis keeps what it has done, so that analyzing the same object
// again, in a later process after this one stopped, resumes rather than starts over. It holds
// records, appended whole and read back in order; one a crash left torn is dropped.
type Journal interface {
	// Next returns the next record appended before, io.EOF after the last.
	Next() ([]byte, error)
	// Keep drops the records after the first n read, so that Append follows them.
	Keep(n int) error
	// Append adds a record after those read (or kept), dropping any not read.
	Append(rec []byte) error
	// Close keeps the journal for a later process; Remove drops it. Either ends its use.
	Close() error
	Remove() error
}

// Journals is a Store that keeps journals, beside its scratch space (which opening clears),
// until they are removed or go unused for long.
type Journals interface {
	// Journal opens key's journal, empty if new, for this process alone: nil if another use
	// holds it. Keys are letters, digits, '.', '-' and '_'.
	Journal(key string) (Journal, error)
}

// Journaler is an Emitter whose store keeps journals: Journal is nil, with no error, if it
// keeps none or another analysis holds key's.
type Journaler interface {
	Journal(key string) (Journal, error)
}

// Journal is key's journal in the store's keeping, if it keeps any.
func (e *emitter) Journal(key string) (Journal, error) {
	js, ok := e.a.root.(Journals)
	if !ok {
		return nil, nil
	}
	return js.Journal(key)
}
