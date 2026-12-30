package reassemble

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestStages(t *testing.T) {
	a := &Archive{archive: &archive{progressMin: 1 << 40}}
	s := a.StartStages(t.Context(), "storing", "x", 100, 100)
	for _, tt := range []struct {
		stage         int // to go to first, if not at it
		done, of      int64
		want          int64
		first, second ChunkState
	}{
		{0, 0, 50, 0, ChunkActive, ChunkWaiting},
		{0, 25, 50, 50, ChunkActive, ChunkWaiting},
		{1, 0, 200, 100, ChunkDone, ChunkActive},
		{1, 50, 200, 125, ChunkDone, ChunkActive},
	} {
		batch := &Archive{archive: a.archive} // another handle of it, as an ingest has
		_, k := batch.withTask(s.In(tt.stage), "ingest", "x", tt.of)
		k.Set(tt.done, 0)
		c := a.Chunks(nil) // before the status, which brings it up to date too
		if c[0].Front != tt.want {
			t.Errorf("%d of %d of stage %d: drawn done to %d, want %d", tt.done, tt.of, tt.stage, c[0].Front, tt.want)
		}
		if got := s.t.status(time.Now()); got.Done != tt.want || got.Total != 200 {
			t.Errorf("%d of %d of stage %d: %d of %d, want %d of 200", tt.done, tt.of, tt.stage, got.Done, got.Total, tt.want)
		}
		at := c[len(c)-1]
		if !slices.Equal(c[0].States, []ChunkState{tt.first, tt.second}) || at.Under != c[0].ID || at.At != int64(100*tt.stage) || at.Len != 100 {
			t.Errorf("%+v", c)
		}
		k.End()
	}
	s.End(nil)
	stopped := a.StartStages(t.Context(), "storing", "y", 100, 100)
	stopped.In(1)
	stopped.End(errors.New("stopped"))
	if e := a.Ended(); len(e) != 2 || e[0].Done != 200 || e[1].Done != 100 {
		t.Errorf("ended: %+v", e)
	}
}

// TestStagesIngest counts what an ingest has worked through, not what it has read.
func TestStagesIngest(t *testing.T) {
	a := &Archive{archive: &archive{progressMin: 1 << 40}}
	const w, u, d, r = ChunkWaiting, ChunkActive, ChunkDone, ChunkReused
	for _, tt := range []struct {
		name   string
		read   int64
		states []ChunkState // of members of 250 bytes; nil: no container
		member int64        // done of the second's analysis
		want   int64
	}{
		{"a plain file, read halfway", 500, nil, 0, 500},
		{"a plain file, read through", 1000, nil, 0, 990},
		{"all read, nothing stored", 1000, []ChunkState{u, u, u, u}, 0, 0},
		{"all read, a member halfway", 1000, []ChunkState{d, u, u, w}, 125, 375},
		{"one stored already", 1000, []ChunkState{r, u, d, w}, 0, 500},
		{"a member stored, its task not ended", 1000, []ChunkState{d, d, u, u}, 250, 500},
		{"all stored, to be committed", 1000, []ChunkState{d, d, r, d}, 0, 990},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := a.StartStages(t.Context(), "storing", "x", 1000)
			defer s.End(nil)
			ctx, in := a.withTask(s.In(0), "ingest", "x", 1000)
			defer in.End()
			in.Set(tt.read, 0)
			if tt.states != nil {
				actx, an := a.withTask(ctx, "analyze", "zip", 1000)
				defer an.End()
				m := newChunkMap()
				for _, st := range tt.states {
					m.set(m.add(250), st)
				}
				an.setChunks(m)
				octx, o := a.withTask(placeIn(actx, 250, 250), "object", "member", 250)
				defer o.End()
				_, dec := a.withTask(octx, "analyze", "gzip", 250)
				defer dec.End()
				dec.Set(tt.member, 0)
			}
			if got := s.t.status(time.Now()).Done; got != tt.want {
				t.Errorf("done %d, want %d", got, tt.want)
			}
		})
	}
}
