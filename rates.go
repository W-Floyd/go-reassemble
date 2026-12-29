package reassemble

import "time"

const (
	// rateWindow outlasts what a pass may leave between crediting its work in flight
	// (WithProgressEvery at a minute, say): over less, its rate would read 0 between.
	rateWindow = 90 * time.Second
	rateLeast  = 30 * time.Second // of samples, before there is a rate
	rateEvery  = 5 * time.Second
)

// rateMeter samples what a task has done.
type rateMeter struct {
	at   []rateSample // the last rateWindow's, oldest first
	last int64        // done, at the last
}

type rateSample struct {
	at  time.Time
	did int64 // since the sample before, or 0 if Done went down: work in flight taken back
}

func (m *rateMeter) sample(now time.Time, done int64) {
	did := max(done-m.last, 0)
	if len(m.at) == 0 {
		did = 0
	}
	for len(m.at) > 0 && now.Sub(m.at[0].at) > rateWindow {
		m.at = m.at[1:]
	}
	m.at, m.last = append(m.at, rateSample{now, did}), done
}

// rate is how much a second was done over the last over, having now done done; over is 0 if
// that is not known yet.
func (m *rateMeter) rate(now time.Time, done int64) (perSec float64, over time.Duration) {
	var did int64
	for _, s := range m.at {
		if over > 0 {
			did += s.did
		} else if d := now.Sub(s.at); d <= rateWindow {
			over = d
		}
	}
	if over < rateLeast {
		return 0, 0
	}
	return float64(did+max(done-m.last, 0)) / over.Seconds(), over
}

// sampleRates samples the tasks Status shows until there are none.
func (a *Archive) sampleRates() {
	t := time.NewTicker(rateEvery)
	defer t.Stop()
	for now := range t.C {
		a.tasks.mu.Lock()
		var shown []*Task
		for _, t := range a.tasks.m {
			if p := a.tasks.m[t.parent]; t.parent == 0 || p != nil && p.parent == 0 {
				shown = append(shown, t)
			}
		}
		a.tasks.sampling = len(shown) > 0
		a.tasks.mu.Unlock()
		if len(shown) == 0 {
			return
		}
		for _, t := range shown {
			t.bringUpToDate()
			t.mu.Lock()
			t.rate.sample(now, t.done-t.from)
			t.mu.Unlock()
		}
	}
}
