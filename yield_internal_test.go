package reassemble

import (
	"testing"
	"testing/synctest"
	"time"
)

// turn is a batch that took the lock before ago, and writes every so often until so long after.
type turn struct {
	began time.Time
	every time.Duration
	until time.Duration
}

func (turn) Checkpoint() error       { return nil }
func (turn) Wanted() <-chan struct{} { return nil }
func (b turn) last(held time.Duration) time.Duration {
	if b.every == 0 {
		return 0
	}
	return min(held, b.until).Truncate(b.every)
}
func (b turn) Turn() (held, idle time.Duration) {
	if b.began.IsZero() {
		return 0, 0
	}
	held = max(time.Since(b.began), 1)
	return held, held - b.last(held)
}

// TestYield: how long a batch goes on once another waits for it.
func TestYield(t *testing.T) {
	const us, ms = time.Microsecond, time.Millisecond
	for _, tt := range []struct {
		name                       string
		held, every, until, commit time.Duration
		want                       time.Duration
	}{
		{"one write", 0, 0, 0, 0, 1 * ms},
		{"writes, then none", 0, 100 * us, 3 * ms, 0, 4 * ms},
		{"writes on", 0, 100 * us, time.Hour, 0, 10 * ms},
		{"has long written", 500 * ms, 100 * us, time.Hour, 0, 0},
		{"has long not", 500 * ms, 0, 0, 0, 0},
		{"writes on, slow to commit", 0, 100 * us, time.Hour, 200 * ms, 200 * ms},
		{"one write, slow to commit", 0, 0, 0, 200 * ms, 20 * ms},
		{"slower to commit than it commits often", 0, 100 * us, time.Hour, time.Minute, time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				time.Sleep(time.Second)
				start := time.Now()
				yield(turn{start.Add(-tt.held), tt.every, tt.until}, tt.commit, nil)
				if got := time.Since(start); got < tt.want || got > tt.want+us {
					t.Errorf("went on for %v, want %v", got, tt.want)
				}
			})
		})
	}
	t.Run("ended", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start, done := time.Now(), make(chan struct{})
			time.AfterFunc(2*ms, func() { close(done) })
			yield(turn{start, 100 * us, time.Hour}, 0, done)
			yield(turn{}, 0, nil) // holds nothing
			if got := time.Since(start); got != 2*ms {
				t.Errorf("went on for %v, want 2ms", got)
			}
		})
	})
}
