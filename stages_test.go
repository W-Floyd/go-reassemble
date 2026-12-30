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
