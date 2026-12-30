//go:build linux || darwin

package mount

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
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
	Unit  string `json:"unit,omitempty"`  // what it counts, if not bytes
	Under uint64 `json:"under,omitempty"` // the task it is part of, and where in it: len 0: all
	At    int64  `json:"at,omitempty"`
	Len   int64  `json:"len,omitempty"`
	Total int64  `json:"total"`
	State int    `json:"state"`           // of it all: waiting, under way or done
	Per   int    `json:"per"`             // chunks to a cell
	Reset bool   `json:"reset,omitempty"` // what is known of it is void: it is new, or its chunks are others
	// Lens are the cells' lengths from the From'th on, in place of what was there.
	From int     `json:"from"`
	Lens []int64 `json:"lens"`
	// Runs are of cells whose state changed: the first's index, how many, and the state. A
	// new cell is waiting unless they say otherwise.
	Runs [][3]int `json:"runs"`
	// Of a delta: its base's size and each chunk's window there (its offset, length, and the
	// anchors that placed it), with Reset; and what the deltas made since took, by chunk.
	BaseSize int64      `json:"baseSize,omitempty"`
	Windows  [][3]int64 `json:"windows,omitempty"`
	Kept     [][2]int64 `json:"kept,omitempty"`
	// Packed are a pack's cells of which more is known: which, and its PackedCell's bytes, Delta, Kept,
	// Alone, Whole and Tried.
	Packed [][6]int64 `json:"packed,omitempty"`
	// Below is, of a build to come, the webToCome it is.
	Below uint64 `json:"below,omitempty"`
}

// webToCome is a reassemble.ToCome, sent once for all the places its row needs it: listed at each, one
// file's would be millions.
type webToCome struct {
	ID    uint64     `json:"id"`
	Row   uint64     `json:"row"` // which it is forgotten with
	Op    string     `json:"op"`
	Total int64      `json:"total"`
	Lens  []int64    `json:"lens"`
	Kids  [][3]int64 `json:"kids"` // where in it, how long, and which
}

// foresee adds to ev c and all it needs, but for those sent.
func (ev *chunksEvent) foresee(c *reassemble.ToCome, row uint64, sent map[uint64]uint64) {
	if _, ok := sent[c.ID]; ok {
		return
	}
	sent[c.ID] = row
	w := webToCome{ID: c.ID, Row: row, Op: c.Name, Total: c.Total, Lens: []int64{}, Kids: [][3]int64{}}
	var at int64
	for _, end := range c.Ends {
		w.Lens = append(w.Lens, end-at)
		at = end
	}
	for _, k := range c.Kids {
		w.Kids = append(w.Kids, [3]int64{k.At, k.Len, int64(k.Build.ID)})
		ev.foresee(k.Build, row, sent)
	}
	ev.ToCome = append(ev.ToCome, w)
}

type chunksEvent struct {
	Gone   []uint64    `json:"gone"` // tasks ended
	Tasks  []webChunks `json:"tasks"`
	ToCome []webToCome `json:"toCome,omitempty"`
	// Fronts are each TaskChunks.Front that moved: the task and how far.
	Fronts [][2]int64 `json:"fronts,omitempty"`
}

func below(c reassemble.TaskChunks) uint64 {
	if c.Below == nil {
		return 0
	}
	return c.Below.ID
}

func changedChunks(old, now reassemble.TaskChunks) webChunks {
	w := webChunks{ID: now.ID, Row: now.Op, Op: now.Kind, Name: now.Name, Unit: now.Unit, Under: now.Under, At: now.At, Len: now.Len, Total: now.Total, State: int(now.State), Per: now.Per, Below: below(now), Lens: []int64{}, Runs: [][3]int{}}
	if old.Per != now.Per || len(old.Windows) != len(now.Windows) || len(now.Ends) < len(old.Ends) {
		w.Reset, old = true, reassemble.TaskChunks{}
		w.BaseSize = now.BaseSize
		for _, x := range now.Windows {
			w.Windows = append(w.Windows, [3]int64{x.Off, x.Len, int64(x.Anchors)})
		}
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
	for i, n := range now.Kept {
		if n >= 0 && (i >= len(old.Kept) || old.Kept[i] != n) {
			w.Kept = append(w.Kept, [2]int64{int64(i), n})
		}
	}
	for i, c := range now.Packed {
		var was reassemble.PackedCell
		if i < len(old.Packed) {
			was = old.Packed[i]
		}
		if c != was {
			w.Packed = append(w.Packed, [6]int64{int64(i), c.Delta, c.Kept, c.Alone, c.Whole, c.Tried})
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
	last, have, fronts := map[uint64]reassemble.TaskChunks{}, map[uint64]uint64{}, map[uint64]int64{}
	foreseen := map[uint64]uint64{} // the ToComes sent, and their rows
	for {
		var ev chunksEvent
		live := map[uint64]bool{}
		for _, c := range d.a.Chunks(have) {
			live[c.ID] = true
			if fronts[c.ID] != c.Front {
				fronts[c.ID] = c.Front
				ev.Fronts = append(ev.Fronts, [2]int64{int64(c.ID), c.Front})
			}
			if v, ok := have[c.ID]; ok && v == c.Version {
				continue
			}
			if c.Below != nil {
				ev.foresee(c.Below, c.Op, foreseen)
			}
			ev.Tasks = append(ev.Tasks, changedChunks(last[c.ID], c))
			last[c.ID], have[c.ID] = c, c.Version
		}
		for id := range last {
			if !live[id] {
				ev.Gone = append(ev.Gone, id)
				delete(last, id)
				delete(have, id)
				delete(fronts, id)
			}
		}
		if ev.Gone != nil {
			maps.DeleteFunc(foreseen, func(_, row uint64) bool { return !live[row] })
		}
		switch {
		case ev.Gone != nil || ev.Tasks != nil || ev.Fronts != nil:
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
