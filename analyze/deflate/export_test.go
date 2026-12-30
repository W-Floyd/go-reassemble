package deflate

import (
	"context"
	"io"

	rf "github.com/W-Floyd/go-rankflate"
)

// AnalyzeFunc is rf.AnalyzeStream's type.
type AnalyzeFunc = func(context.Context, io.ReaderAt, int64, io.Writer, io.Writer, *rf.Options) (*rf.Result, error)

// SetAnalyze has f analyze streams for rankflate in a test, returning a func that restores it.
func SetAnalyze(f AnalyzeFunc) func() {
	of := analyzeStream
	analyzeStream = f
	return func() { analyzeStream = of }
}

// SetRankflate sets rankflateFrom and RankflateChunk for a test, returning a func that
// restores them.
func SetRankflate(from int64, chunk int) func() {
	of, oc := SetRankflateFrom(from), RankflateChunk
	RankflateChunk = chunk
	return func() { SetRankflateFrom(of); RankflateChunk = oc }
}

// SetRankflateRefused sets rankflateRefused for a test, returning a func that restores it.
func SetRankflateRefused(n int64) func() {
	old := rankflateRefused
	rankflateRefused = n
	return func() { rankflateRefused = old }
}

// RankflateFallbacks are the rankflate analyses that fell back to preflate.
func RankflateFallbacks() int64 { return rankflateFallbacks.Load() }

// RankflatePriors are the rankflate analyses that took another stream's parameters.
func RankflatePriors() int64 { return rankflatePriors.Load() }

// SetResume sets ResumeFrom, and a func told of each chunk journaled, for a test, returning a
// func that restores them.
func SetResume(from int64, hook func(k int)) func() {
	of, oh := ResumeFrom, checkpointed
	ResumeFrom, checkpointed = from, hook
	return func() { ResumeFrom, checkpointed = of, oh }
}

// RankflateResumed are the chunks rankflate analyses took from a journal.
func RankflateResumed() int64 { return rankflateResumed.Load() }

const RankflateRev = rankflateRev
