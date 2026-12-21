package deflate

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	rf "github.com/W-Floyd/go-rankflate"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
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

// Counts, for tests: rankflate analyses that fell back to preflate, and that took a prior.
var rankflateFallbacks, rankflatePriors atomic.Int64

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
	known, fitted := priors.begin(ctx, obj.Hint().Group)
	defer fitted(nil) // a fit that failed: those waiting fit their own
	go func() {
		defer close(done)
		res, aerr = rf.AnalyzeStream(ctx, obj, size, &capped{w: pw, n: rankflate.MaxPlain(size)}, &side, &rf.Options{
			ChunkSize:    RankflateChunk,
			Verify:       true,
			VerifySample: sample,
			MaxSide:      maxCorrections,
			MaxChunk:     rankflateMaxChunk,
			Progress:     prog,
			Priors:       known,
			Fitted:       func(p rf.Prior) { fitted(&p) },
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
	if res.FromPrior {
		rankflatePriors.Add(1)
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
		"side", res.Index.Side, "chunks", len(res.Index.Chunks), "stored", res.Stored, "params", fmt.Sprint(res.Params), "prior", res.FromPrior, "share", res.Share)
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

// priors are the parameters rankflate fitted on recent groups' streams (Hint.Group), for the
// rest of each group to try before fitting their own: Detect costs dozens of encodes of a
// stream's start, many times the analysis of a small one, and one archive's members are
// mostly from one encoder. A group's streams analyzed alongside its first wait for that one's
// fit rather than each fitting its own.
var priors = priorCache{m: map[string]*priorGroup{}}

// priorGroups and priorsPerGroup bound priors: the groups being analyzed at once (a rescan,
// largest first, reaches one archive's members far apart), and the encoders one archive mixes.
const priorGroups, priorsPerGroup = 4096, 4

type priorCache struct {
	mu    sync.Mutex
	m     map[string]*priorGroup
	order []string // groups, oldest first
}

type priorGroup struct {
	priors  []rf.Prior    // cheapest first
	fitting chan struct{} // closed when the stream fitting first has its parameters
}

// begin returns the priors of group for a stream about to be analyzed, waiting for the
// group's first fit if one is under way, and what to call with each fit the stream makes
// (nil, at the end of its analysis, ends its turn as the group's first).
func (c *priorCache) begin(ctx context.Context, group string) ([]rf.Prior, func(*rf.Prior)) {
	if group == "" {
		return nil, func(*rf.Prior) {}
	}
	c.mu.Lock()
	g := c.group(group)
	if len(g.priors) == 0 && g.fitting != nil {
		ch := g.fitting
		c.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
		}
		c.mu.Lock()
	}
	known := slices.Clone(g.priors)
	var first chan struct{}
	if len(known) == 0 && g.fitting == nil {
		first = make(chan struct{})
		g.fitting = first
	}
	c.mu.Unlock()
	return known, func(p *rf.Prior) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if p != nil {
			c.add(c.group(group), *p)
		}
		if first != nil {
			close(first)
			if g.fitting == first {
				g.fitting = nil
			}
			first = nil
		}
	}
}

// group returns group's entry, made if new; c.mu is held.
func (c *priorCache) group(name string) *priorGroup {
	g := c.m[name]
	if g == nil {
		if len(c.order) == priorGroups {
			delete(c.m, c.order[0])
			c.order = c.order[1:]
		}
		g = &priorGroup{}
		c.m[name] = g
		c.order = append(c.order, name)
	}
	return g
}

// add records p for g, the cheapest first; c.mu is held.
func (c *priorCache) add(g *priorGroup, p rf.Prior) {
	if slices.ContainsFunc(g.priors, func(q rf.Prior) bool { return q.Params == p.Params }) || len(g.priors) == priorsPerGroup {
		return
	}
	g.priors = append(g.priors, p)
	slices.SortStableFunc(g.priors, func(a, b rf.Prior) int { return cmp.Compare(a.Share, b.Share) })
}

// RedoPreflate is what Archive.RedoWith takes to move to rankflate the streams deflate
// left on preflate that it would now try rankflate on first (RankflateFrom and up): rankflate
// failed on many before go-rapidgzip split blocks past its chunk bound. Each is offered to
// rankflate alone, and keeps its preflate recipe where rankflate fails again.
func RedoPreflate() reassemble.RedoOptions {
	op := preflate.ID.String()
	return reassemble.RedoOptions{
		Select: func(r *reassemble.Recipe) bool {
			return r.Op == op && RankflateFrom > 0 && r.Target.Size >= RankflateFrom
		},
		Analyzer: Analyzer{RankflateOnly: true},
	}
}
