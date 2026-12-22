// Package deflate decomposes a raw deflate stream, which a container (zip, gzip) emits with
// Hint.Kind "deflate", into its plain content and preflate corrections.
//
// Built without cgo it has neither preflate nor zlib, only rankflate, which takes streams of
// RankflateFrom and up: smaller ones stay opaque unless the caller lowers it. A store written
// with cgo may hold preflate@1 and zlib@1 recipes such a build cannot read: check
// Archive.CheckOps on opening one.
package deflate

import (
	"context"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "deflate", Version: 1}

// Kind is the hint containers give raw deflate streams.
const Kind = "deflate"

// maxCorrections is the largest share of the stream the corrections may be. Past it the
// stream is no better stored as its content: preflate does not know its compressor, and
// every read would pay for a rebuild that saves little.
const maxCorrections = 0.25

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return parallelDoc }

// KindFingerprint says what this build analyzes a stream with: one left opaque is tried again
// by a build with more.
func (Analyzer) KindFingerprint(kind string) string {
	if kind != Kind {
		return ""
	}
	return fingerprint()
}

func (Analyzer) Sniff(_ []byte, size int64, hint reassemble.Hint) bool {
	return hint.Kind == Kind && size > 0
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	if p, err := byZlib(obj, emit); p != nil || err != nil {
		return p, err
	}
	if RankflateFrom > 0 && obj.Size() >= RankflateFrom {
		p, err := byRankflate(ctx, obj, emit)
		if err == nil || ctx.Err() != nil || !preflates(ctx, obj) {
			return p, err
		}
		reassemble.LogOf(ctx).Warn("deflate: rankflate failed, analyzing with preflate", "object", obj.Hint().Path, "size", obj.Size(), "err", err)
		rankflateFallbacks.Add(1)
	}
	return byPreflate(ctx, obj, emit)
}

// reportEnd tells obj's container, if it asked (Hint.End), that its stream ends at n.
func reportEnd(obj reassemble.Object, n int64) {
	if f := obj.Hint().End; f != nil {
		f(n)
	}
}
