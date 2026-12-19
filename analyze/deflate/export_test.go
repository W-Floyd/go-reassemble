package deflate

// SetSplitAbove sets splitAbove for a test, returning a func that restores it.
func SetSplitAbove(n int64) func() {
	old := splitAbove
	splitAbove = n
	return func() { splitAbove = old }
}

// SetParallel sets resumed analysis's workers, group and lead for a test, returning a func
// that restores them.
func SetParallel(workers int, group, lead int64) func() {
	ow, og, ol := ParallelWorkers, ParallelGroup, ParallelLead
	ParallelWorkers, ParallelGroup, ParallelLead = workers, group, lead
	return func() { ParallelWorkers, ParallelGroup, ParallelLead = ow, og, ol }
}

// ParallelStats are the analyses that fell back to split, and the last one's groups.
func ParallelStats() (fallbacks, groups int64) {
	return parallelFallbacks.Load(), parallelGroups.Load()
}

// SetRankflate sets RankflateFrom and RankflateChunk for a test, returning a func that
// restores them.
func SetRankflate(from int64, chunk int) func() {
	of, oc := RankflateFrom, RankflateChunk
	RankflateFrom, RankflateChunk = from, chunk
	return func() { RankflateFrom, RankflateChunk = of, oc }
}

// SetPreflateFrame sets PreflateFrame and the frame a block past it retries in, for a test,
// returning a func that restores them.
func SetPreflateFrame(frame, retry int) func() {
	of, or := PreflateFrame, preflateRetry
	PreflateFrame, preflateRetry = frame, retry
	return func() { PreflateFrame, preflateRetry = of, or }
}

// FrameRetries are the analyses retried in larger frames.
func FrameRetries() int64 { return frameRetries.Load() }

// RankflateFallbacks are the rankflate analyses that fell back to preflate.
func RankflateFallbacks() int64 { return rankflateFallbacks.Load() }

// RankflatePriors are the rankflate analyses that took another stream's parameters.
func RankflatePriors() int64 { return rankflatePriors.Load() }
