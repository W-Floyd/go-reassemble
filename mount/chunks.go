//go:build linux || darwin

package mount

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
)

const (
	chunksTick = 100 * time.Millisecond // pack can finish more chunks a second than a page draws
	chunksPing = 15 * time.Second
)

// webChunks is what changed of a task's chunks since the last event.
type webChunks struct {
	ID    uint64 `json:"id"`
	Row   uint64 `json:"row"` // the webTask it is under
	Op    string `json:"op"`
	Name  string `json:"name"`
	Total int64  `json:"total"`
	Per   int    `json:"per"`             // chunks to a cell
	Reset bool   `json:"reset,omitempty"` // what is known of it is void: it is new, or Per changed
	// Lens are the cells' lengths from the From'th on, in place of what was there.
	From int     `json:"from"`
	Lens []int64 `json:"lens"`
	// Runs are of cells whose state changed: the first's index, how many, and the state. A
	// new cell is waiting unless they say otherwise.
	Runs [][3]int `json:"runs"`
}

type chunksEvent struct {
	Gone  []uint64    `json:"gone"` // tasks ended
	Tasks []webChunks `json:"tasks"`
}

func changedChunks(old, now reassemble.TaskChunks) webChunks {
	w := webChunks{ID: now.ID, Row: now.Op, Op: now.Kind, Name: now.Name, Total: now.Total, Per: now.Per, Lens: []int64{}, Runs: [][3]int{}}
	if old.Per != now.Per {
		w.Reset, old = true, reassemble.TaskChunks{}
	}
	for w.From < len(old.Ends) && old.Ends[w.From] == now.Ends[w.From] {
		w.From++
	}
	var at int64
	if w.From > 0 {
		at = now.Ends[w.From-1]
	}
	for _, end := range now.Ends[w.From:] {
		w.Lens = append(w.Lens, end-at)
		at = end
	}
	for i, s := range now.States {
		was := reassemble.ChunkWaiting
		if i < len(old.States) {
			was = old.States[i]
		}
		if s == was {
			continue
		}
		if k := len(w.Runs) - 1; k >= 0 && w.Runs[k][0]+w.Runs[k][1] == i && w.Runs[k][2] == int(s) {
			w.Runs[k][1]++
		} else {
			w.Runs = append(w.Runs, [3]int{i, 1, int(s)})
		}
	}
	return w
}

// serveChunks streams the chunks of the tasks in flight as server-sent events: all of them,
// then what changes.
func (d *drops) serveChunks(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store, no-transform") // compressed by a proxy, they would be held back
	h.Set("X-Accel-Buffering", "no")
	out := http.NewResponseController(w)
	send := func(format string, args ...any) bool {
		_, err := fmt.Fprintf(w, format, args...)
		return err == nil && out.Flush() == nil
	}
	if !send("retry: 1000\n\n") {
		return
	}
	tick := time.NewTicker(chunksTick)
	defer tick.Stop()
	sent := time.Now()
	last, have := map[uint64]reassemble.TaskChunks{}, map[uint64]uint64{}
	for {
		var ev chunksEvent
		live := map[uint64]bool{}
		for _, c := range d.a.Chunks(have) {
			live[c.ID] = true
			if v, ok := have[c.ID]; ok && v == c.Version {
				continue
			}
			ev.Tasks = append(ev.Tasks, changedChunks(last[c.ID], c))
			last[c.ID], have[c.ID] = c, c.Version
		}
		for id := range last {
			if !live[id] {
				ev.Gone = append(ev.Gone, id)
				delete(last, id)
				delete(have, id)
			}
		}
		switch {
		case ev.Gone != nil || ev.Tasks != nil:
			b, err := json.Marshal(ev)
			if err != nil || !send("data: %s\n\n", b) {
				return
			}
			sent = time.Now()
		case time.Since(sent) > chunksPing: // finds a connection gone, too
			if !send(": ping\n\n") {
				return
			}
			sent = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-r.Context().Done():
			return
		case <-tick.C:
		}
	}
}
