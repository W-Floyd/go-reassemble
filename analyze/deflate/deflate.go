// Package deflate decomposes a raw deflate stream, which a container (zip, gzip) emits with
// Hint.Kind "deflate", into its plain content and preflate corrections.
//
// Built without cgo it uses neither preflate nor zlib, only rankflate, which takes streams of
// SetRankflateFrom's size and up: smaller ones stay opaque unless the caller lowers it. A store written
// with cgo may hold preflate@1 and zlib@1 recipes such a build cannot read: check
// Archive.CheckOps on opening one.
package deflate

import (
	"context"
	"errors"
	"fmt"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "deflate", Version: 1}

// Kind is the hint containers give raw deflate streams.
const Kind = "deflate"

// maxCorrections is the largest share of the stream the corrections may be. Past it the
// stream is no better stored as its content: preflate does not know its compressor, and
// every read would pay for a rebuild that saves little.
const maxCorrections = 0.25

// Analyzer's zero value takes rankflate-from as it is when asked; Refresh's keeps one value,
// so that what it analyzes with and what it is recorded as having tried agree.
type Analyzer struct {
	fixed bool
	from  int64
}

// Refresh is the analyzer for one ingest or rescan.
func (a Analyzer) Refresh(reassemble.NoteReader) reassemble.Analyzer {
	return Analyzer{true, rankflateFrom.Load()}
}

func (a Analyzer) rankflateFrom() int64 {
	if a.fixed {
		return a.from
	}
	return rankflateFrom.Load()
}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return parallelDoc }

// KindFingerprint says what this build analyzes a stream with: one left opaque is tried again
// by a build with more.
func (a Analyzer) KindFingerprint(kind string) string {
	if kind != Kind {
		return ""
	}
	return fingerprint(a.rankflateFrom())
}

func (Analyzer) FingerprintedKinds() []string { return []string{Kind} }

func (Analyzer) Sniff(_ []byte, size int64, hint reassemble.Hint) bool {
	return hint.Kind == Kind && size > 0
}

func (a Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	if p, err := byZlib(obj, emit); p != nil || err != nil {
		return p, err
	}
	if from := a.rankflateFrom(); from > 0 && obj.Size() >= from {
		p, err := byRankflate(ctx, obj, emit)
		if err == nil || ctx.Err() != nil || !preflates(ctx, obj) {
			return p, err
		}
		reassemble.LogOf(ctx).Warn("deflate: rankflate failed, analyzing with preflate", "object", obj.Hint().Path, "size", obj.Size(), "err", err)
		rankflateFallbacks.Add(1)
		return byPreflate(ctx, obj, emit)
	}
	p, err := byPreflate(ctx, obj, emit)
	if err == nil || ctx.Err() != nil || errors.Is(err, errEndsEarly) || !preflates(ctx, obj) || !takesRefused(a.rankflateFrom()) || obj.Size() < rankflateRefused {
		return p, err
	}
	reassemble.LogOf(ctx).Info("deflate: preflate refused, analyzing with rankflate", "object", obj.Hint().Path, "size", obj.Size(), "err", err)
	p, rerr := byRankflate(ctx, obj, emit)
	if rerr != nil {
		return nil, fmt.Errorf("%w; rankflate: %w", err, rerr)
	}
	return p, nil
}

// errEndsEarly is an object with more after its stream, which no analysis takes: its container
// is told where it ends, and emits just that.
var errEndsEarly = errors.New("the stream ends early")

// reportEnd tells obj's container, if it asked (Hint.End), that its stream ends at n.
func reportEnd(obj reassemble.Object, n int64) {
	if f := obj.Hint().End; f != nil {
		f(n)
	}
}

// plainHint is the hint of obj's plain text.
func plainHint(obj reassemble.Object) reassemble.Hint {
	h := obj.Hint()
	return reassemble.Hint{Path: h.Path, Synthetic: h.Part}
}
