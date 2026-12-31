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
	"github.com/W-Floyd/go-reassemble/ops/rankflate"
)

// rankflateFrom is the smallest stream rankflate analyzes first (0: none). Its Detect costs
// 50-340 ms a stream, many small streams' worth of preflate; past a few MiB rankflate is
// 1.5-3x faster a core and scales across all of them. The CLI's -tune rankflate-from sets it.
var rankflateFrom atomic.Int64

func init() { rankflateFrom.Store(64 << 20) }

// rankflateRefused is the smallest stream rankflate analyzes after preflate refuses it, unless
// it takes none (rankflateFrom): it knows encoders preflate does not. Most of an archive's take the
// parameters fitted on its first (priors): 60 of 4 KiB to 1 MiB took 77 ms each, 174 fitting their own.
var rankflateRefused int64 = 4 << 10

// takesRefused reports whether, taking first streams of from bytes and up, rankflate is left any
// that preflate refuses.
func takesRefused(from int64) bool { return from > rankflateRefused }

// SetRankflateFrom sets the smallest stream rankflate analyzes first (64 MiB; 0: none, nor any preflate refuses), for
// ingests and rescans begun after it, and returns what it was. A stream left opaque under
// another setting is tried again by a rescan.
func SetRankflateFrom(n int64) (old int64) { return rankflateFrom.Swap(n) }

// rankflateRev is the go-rankflate commit go.mod pins: the next may take streams this refuses.
const rankflateRev = "4861958d84eb"

// rankflateOffer names the streams rankflate is offered, those of from bytes and up, and which rankflate: "" if none are.
func rankflateOffer(from int64) string {
	if from <= 0 {
		return ""
	}
	return fmt.Sprintf("rankflate-%s-%d", rankflateRev, from)
}

// RankflateChunk is the plain text per rankflate chunk: a range read rebuilds at least one.
var RankflateChunk = 1 << 20

// rankflateMaxChunk fails, to preflate, a stream with one block past it: rankflate holds a
// chunk about 6 times over, on every worker.
const rankflateMaxChunk = 256 << 20

// Counts, for tests: rankflate analyses that fell back to preflate, that took a prior, and
// chunks resumed from a journal.
var rankflateFallbacks, rankflatePriors, rankflateResumed atomic.Int64

// analyzeStream is rf.AnalyzeStream, but in tests.
var analyzeStream = rf.AnalyzeStream

// byRankflate proposes rankflate@1 for obj, storing its plain text as a child as rankflate
// decodes it. Side information past maxCorrections of the stream stops it early. Like
// split, a failure may leave the child stored, unreferenced until a GC.
func byRankflate(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (p *reassemble.Proposal, err error) {
	known, turn := priors.begin(ctx, obj.Hint().Group)
	defer func() { turn.end(err) }()
	p, err = rankflateWith(ctx, obj, emit, known, turn)
	if errors.Is(err, rf.ErrPriorTooCostly) && ctx.Err() == nil {
		reassemble.LogOf(ctx).Info("deflate: rankflate, again with parameters of its own", "object", obj.Hint().Path, "size", obj.Size(), "err", err)
		p, err = rankflateWith(ctx, obj, emit, nil, turn)
	}
	return p, err
}

// rankflateWith is byRankflate, trying known first and offering turn's group what it fits.
func rankflateWith(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter, known []rf.Prior, turn *priorTurn) (*reassemble.Proposal, error) {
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
	jr := openResume(ctx, obj, emit)
	go func() {
		defer close(done)
		o := &rf.Options{
			ChunkSize:    RankflateChunk,
			Verify:       true,
			VerifySample: sample,
			MaxSide:      maxCorrections,
			MaxChunk:     rankflateMaxChunk,
			Progress:     prog,
			Priors:       known,
			Fitted:       turn.fitted,
		}
		jr.options(o)
		res, aerr = analyzeStream(ctx, obj, size, &capped{w: pw, n: rankflate.MaxPlain(size)}, &side, o)
		pw.CloseWithError(aerr)
	}()
	p, err := emit.Child(pr, plainHint(obj))
	pr.CloseWithError(errors.New("deflate: plain text no longer read")) // unblocks AnalyzeStream if Child gave up
	<-done
	reassemble.ReportBehind(ctx, prog.Snapshot().Done, size)
	jr.end(cmp.Or(aerr, err))
	if jr.resumes() && errors.Is(aerr, rf.ErrTooCostly) { // the journal does not say if its parameters were a prior
		aerr = fmt.Errorf("%w, resumed: %w", rf.ErrPriorTooCostly, aerr)
	}
	switch {
	case aerr != nil:
		return nil, aerr
	case err != nil:
		return nil, err
	}
	if res.FromPrior {
		rankflatePriors.Add(1)
	}
	rankflateResumed.Add(int64(jr.resumed()))
	reportEnd(obj, res.Index.End)
	if res.Index.End != size {
		return nil, fmt.Errorf("%w: at %d of %d bytes", errEndsEarly, res.Index.End, size)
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
		"side", res.Index.Side, "chunks", len(res.Index.Chunks), "resumed", jr.resumed(), "stored", res.Stored, "params", fmt.Sprint(res.Params), "prior", res.FromPrior, "share", res.Share)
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
	priors  []groupPrior  // cheapest first
	fitting chan struct{} // closed when the stream fitting first has its parameters
}

type groupPrior struct {
	rf.Prior
	fits int // streams that fitted it, less those then too costly with it
}

// priorTurn is one stream's analysis, among its group's.
type priorTurn struct {
	c       *priorCache // nil: in no group
	group   string
	first   chan struct{} // the group's fitting, if this stream is its first
	offered []rf.Params
}

// begin returns the priors of group for a stream about to be analyzed, waiting for the
// group's first fit if one is under way, and the stream's turn, to be ended.
func (c *priorCache) begin(ctx context.Context, group string) ([]rf.Prior, *priorTurn) {
	if group == "" {
		return nil, &priorTurn{}
	}
	t := &priorTurn{c: c, group: group}
	c.mu.Lock()
	defer c.mu.Unlock()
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
	var known []rf.Prior
	for _, p := range g.priors {
		known = append(known, p.Prior)
	}
	if len(known) == 0 && g.fitting == nil {
		t.first = make(chan struct{})
		g.fitting = t.first
	}
	return known, t
}

// fitted offers the group a fit the stream made, before its analysis has shown it to suit:
// those analyzed alongside wait for it.
func (t *priorTurn) fitted(p rf.Prior) {
	if t.c == nil {
		return
	}
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	if t.c.add(t.c.group(t.group), p) {
		t.offered = append(t.offered, p.Params)
	}
	t.settle()
}

// end ends the turn with the analysis's error: too costly, what it offered is withdrawn.
func (t *priorTurn) end(err error) {
	if t.c == nil {
		return
	}
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	if errors.Is(err, rf.ErrTooCostly) {
		if g := t.c.m[t.group]; g != nil {
			for _, p := range t.offered {
				g.withdraw(p)
			}
		}
	}
	t.settle()
}

// settle lets go those waiting for the group's first fit; c.mu is held.
func (t *priorTurn) settle() {
	if t.first == nil {
		return
	}
	close(t.first)
	if g := t.c.m[t.group]; g != nil && g.fitting == t.first {
		g.fitting = nil
	}
	t.first = nil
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

// add records p for g, the cheapest first, and says whether g has it; c.mu is held.
func (c *priorCache) add(g *priorGroup, p rf.Prior) bool {
	if i := g.index(p.Params); i >= 0 {
		g.priors[i].fits++
		return true
	}
	if len(g.priors) == priorsPerGroup {
		return false
	}
	g.priors = append(g.priors, groupPrior{p, 1})
	slices.SortStableFunc(g.priors, func(a, b groupPrior) int { return cmp.Compare(a.Share, b.Share) })
	return true
}

func (g *priorGroup) index(p rf.Params) int {
	return slices.IndexFunc(g.priors, func(q groupPrior) bool { return q.Params == p })
}

// withdraw takes back one fit of p, and p with its last.
func (g *priorGroup) withdraw(p rf.Params) {
	if i := g.index(p); i >= 0 {
		if g.priors[i].fits--; g.priors[i].fits == 0 {
			g.priors = slices.Delete(g.priors, i, i+1)
		}
	}
}
