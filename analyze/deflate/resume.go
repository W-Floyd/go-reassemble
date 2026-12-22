package deflate

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sync"

	rf "github.com/W-Floyd/go-rankflate"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/rankflate"
)

// ResumeFrom is the smallest stream whose rankflate analysis is journaled chunk by chunk, so
// that one the process stopped resumes where it was when the stream is analyzed again (0:
// none). A chunk's side information is a few percent of its stream.
var ResumeFrom int64 = 256 << 20

// checkpointed is told of each chunk journaled, for tests.
var checkpointed = func(k int) {}

// resumeHead is a journal's first record: what its chunks were analyzed under. Chunks resume
// only under the same.
type resumeHead struct {
	Op       string
	Chunk    int
	MaxChunk int
	MaxSide  float64
	Params   rf.Params
}

func currentHead(p rf.Params) resumeHead {
	return resumeHead{rankflate.ID.String(), RankflateChunk, rankflateMaxChunk, maxCorrections, p}
}

// resumer journals a stream's rankflate analysis: a header, then a record per chunk (its
// bits' start and end, whether it adapted, its side information).
type resumer struct {
	ctx    context.Context
	j      reassemble.Journal
	params *rf.Params // the journal's, if its chunks resume
	read   int        // its chunks read back
	mu     sync.Mutex
	begun  bool
	failed bool
}

// openResume is obj's journal, nil if obj is too small, unnamed yet, or its store keeps none,
// or another analysis of it holds it.
func openResume(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) *resumer {
	jr, ok := emit.(reassemble.Journaler)
	id := obj.Digests().ID
	if !ok || ResumeFrom <= 0 || obj.Size() < ResumeFrom || id == (reassemble.Hash{}) {
		return nil
	}
	j, err := jr.Journal("rankflate-" + id.String())
	if err != nil {
		reassemble.LogOf(ctx).Warn("deflate: journal", "object", obj.Hint().Path, "err", err)
	}
	if j == nil {
		return nil
	}
	r := &resumer{ctx: ctx, j: j}
	var h resumeHead
	if rec, err := j.Next(); err == nil && json.Unmarshal(rec, &h) == nil && h.Params.Valid() && h == currentHead(h.Params) {
		r.params = &h.Params
	}
	return r
}

// options has o journal its chunks, and resume from those journaled.
func (r *resumer) options(o *rf.Options) {
	if r == nil {
		return
	}
	if r.params != nil {
		o.Params, o.Resume = r.params, r.resume
	}
	o.Checkpoint = r.checkpoint
}

func (r *resumer) resume(k int) (rf.Analyzed, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if k != r.read || r.begun {
		return rf.Analyzed{}, false
	}
	rec, err := r.j.Next()
	if err != nil {
		return rf.Analyzed{}, false
	}
	start, n := binary.Uvarint(rec)
	end, m := binary.Uvarint(rec[max(n, 0):])
	if n <= 0 || m <= 0 || len(rec) < n+m+1 {
		return rf.Analyzed{}, false
	}
	r.read++
	return rf.Analyzed{Start: int64(start), End: int64(end), Adapted: rec[n+m] != 0, Side: rec[n+m+1:]}, true
}

func (r *resumer) checkpoint(p rf.Params, k int, c rf.Analyzed) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed {
		return
	}
	var err error
	if !r.begun { // the chunks before k resumed: those after go
		r.begun = true
		if r.params != nil {
			err = r.j.Keep(1 + k)
		} else if err = r.j.Keep(0); err == nil {
			var h []byte
			if h, err = json.Marshal(currentHead(p)); err == nil {
				err = r.j.Append(h)
			}
		}
	}
	if err == nil {
		rec := binary.AppendUvarint(nil, uint64(c.Start))
		rec = binary.AppendUvarint(rec, uint64(c.End))
		rec = append(rec, b2b(c.Adapted))
		err = r.j.Append(append(rec, c.Side...))
	}
	if err == nil {
		checkpointed(k)
	}
	if err != nil {
		r.failed = true
		reassemble.LogOf(r.ctx).Warn("deflate: journal", "err", err)
	}
}

// end keeps the journal if the analysis was interrupted, else removes it: done, or failed for
// good.
func (r *resumer) end(err error) {
	if r == nil {
		return
	}
	if err != nil && (r.ctx.Err() != nil || errors.Is(err, context.Canceled)) {
		r.j.Close()
		return
	}
	r.j.Remove()
}

// resumes says whether the analysis took its parameters from the journal.
func (r *resumer) resumes() bool { return r != nil && r.params != nil }

// resumed is how many chunks were taken from the journal.
func (r *resumer) resumed() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.read
}

func b2b(b bool) byte {
	if b {
		return 1
	}
	return 0
}
