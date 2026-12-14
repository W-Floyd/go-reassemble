package deflate

// SetSplitAbove sets splitAbove for a test, returning a func that restores it.
func SetSplitAbove(n int64) func() {
	old := splitAbove
	splitAbove = n
	return func() { splitAbove = old }
}

// SetParallel sets resumed analysis's workers, group and lead, and rapidgzip's chunk, for a
// test, returning a func that restores them.
func SetParallel(workers int, group, lead, chunk int64) func() {
	ow, og, ol, oc := ParallelWorkers, ParallelGroup, ParallelLead, parallelChunk
	ParallelWorkers, ParallelGroup, ParallelLead, parallelChunk = workers, group, lead, chunk
	return func() { ParallelWorkers, ParallelGroup, ParallelLead, parallelChunk = ow, og, ol, oc }
}

// ParallelStats are the analyses that fell back to split, and the last one's groups.
func ParallelStats() (fallbacks, groups int64) {
	return parallelFallbacks.Load(), parallelGroups.Load()
}
