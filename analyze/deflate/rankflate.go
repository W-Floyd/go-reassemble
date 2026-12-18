package deflate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	rf "github.com/W-Floyd/go-rankflate"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/rankflate"
)

// RankflateFrom is the smallest stream rankflate analyzes first (0: none). Its Detect costs
// 50-340 ms a stream, many small streams' worth of preflate; past a few MiB rankflate is
// 1.5-3x faster a core and scales across all of them. The CLI's -tune rankflate-from sets it.
var RankflateFrom int64 = 64 << 20

// RankflateChunk is the plain text per rankflate chunk: a range read rebuilds at least one.
var RankflateChunk = 1 << 20

// rankflateMaxChunk fails, to preflate, a stream with one block past it: rankflate holds a
// chunk about 6 times over, on every worker.
const rankflateMaxChunk = 256 << 20

// Counts, for tests: rankflate analyses that fell back to preflate.
var rankflateFallbacks atomic.Int64

// byRankflate proposes rankflate@1 for obj, storing its plain text as a child as rankflate
// decodes it. Side information past maxCorrections of the stream stops it early. Like
// split, a failure may leave the child stored, unreferenced until a GC.
func byRankflate(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	pr, pw := io.Pipe()
	var side bytes.Buffer
	var res *rf.Result
	var aerr error
	done := make(chan struct{})
	prog := new(rf.Progress)
	// Held, the stream's bytes stay until the alias pass's rebuild proves the recipe, so no
	// chunk is rebuilt here; else every one is, Verify alone checking the parse.
	held := emit.HoldForProof(size)
	sample := 1
	if held {
		sample = 0
	}
	// Its inflate reads the stream well ahead of the analysis: report the analysis.
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				reassemble.ReportBehind(ctx, prog.Snapshot().Done, size)
			case <-done:
				return
			}
		}
	}()
	go func() {
		defer close(done)
		res, aerr = rf.AnalyzeStream(ctx, obj, size, &capped{w: pw, n: rankflate.MaxPlain(size)}, &side, &rf.Options{
			ChunkSize:    RankflateChunk,
			Verify:       true,
			VerifySample: sample,
			MaxSide:      maxCorrections,
			MaxChunk:     rankflateMaxChunk,
			Progress:     prog,
		})
		pw.CloseWithError(aerr)
	}()
	p, err := emit.Child(pr, reassemble.Hint{Path: obj.Hint().Path})
	pr.CloseWithError(errors.New("deflate: plain text no longer read")) // unblocks AnalyzeStream if Child gave up
	<-done
	reassemble.ReportBehind(ctx, prog.Snapshot().Done, size)
	switch {
	case aerr != nil:
		return nil, aerr
	case err != nil:
		return nil, err
	}
	reportEnd(obj, res.Index.End)
	if res.Index.End != size {
		return nil, fmt.Errorf("the stream ends at %d of %d bytes", res.Index.End, size)
	}
	var s reassemble.InputSpec
	if side.Len() <= reassemble.MaxInline {
		s, err = emit.Data(side.Bytes())
	} else {
		s, err = emit.Raw(&side)
	}
	if err != nil {
		return nil, err
	}
	var xi reassemble.InputSpec
	if b := res.Index.Encode(); len(b) <= reassemble.MaxInline {
		xi, err = emit.Data(b)
	} else {
		xi, err = emit.Raw(bytes.NewReader(b))
	}
	if err != nil {
		return nil, err
	}
	reassemble.LogOf(ctx).Info("deflate: rankflate", "object", obj.Hint().Path, "size", size, "plain", res.Index.Plain,
		"side", res.Index.Side, "chunks", len(res.Index.Chunks), "stored", res.Stored, "params", fmt.Sprint(res.Params))
	return &reassemble.Proposal{Op: rankflate.ID, Params: struct{}{}, Inputs: []reassemble.InputSpec{p, s, xi}, Verified: !held, Provisional: held}, nil
}

// capped fails a write past n bytes: a deflate bomb stops rather than filling the store.
type capped struct {
	w io.Writer
	n int64
}

func (c *capped) Write(p []byte) (int, error) {
	if int64(len(p)) > c.n {
		return 0, errors.New("deflate: plain text past the most a stream this size may inflate to")
	}
	c.n -= int64(len(p))
	return c.w.Write(p)
}
