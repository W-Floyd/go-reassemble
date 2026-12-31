//go:build linux || darwin

package mount

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func TestChangedChunks(t *testing.T) {
	const w, q, a, d, r = reassemble.ChunkWaiting, reassemble.ChunkQueued, reassemble.ChunkActive, reassemble.ChunkDone, reassemble.ChunkReused
	type chunks struct {
		per    int
		ends   []int64
		states []reassemble.ChunkState
	}
	for _, tt := range []struct {
		name     string
		old, now chunks
		want     webChunks
	}{
		{"new", chunks{}, chunks{1, []int64{4, 6, 9}, []reassemble.ChunkState{d, d, w}},
			webChunks{Per: 1, Reset: true, Lens: []int64{4, 2, 3}, Runs: [][3]int{{0, 2, 3}}}},
		{"one state", chunks{1, []int64{4, 6, 9}, []reassemble.ChunkState{d, a, w}}, chunks{1, []int64{4, 6, 9}, []reassemble.ChunkState{d, r, w}},
			webChunks{Per: 1, From: 3, Lens: []int64{}, Runs: [][3]int{{1, 1, 4}}}},
		{"more, the last grown", chunks{2, []int64{4, 6}, []reassemble.ChunkState{d, d}}, chunks{2, []int64{4, 8, 9}, []reassemble.ChunkState{d, a, a}},
			webChunks{Per: 2, From: 1, Lens: []int64{4, 1}, Runs: [][3]int{{1, 2, 2}}}},
		{"queued", chunks{1, []int64{4}, []reassemble.ChunkState{a}}, chunks{1, []int64{4}, []reassemble.ChunkState{q}},
			webChunks{Per: 1, From: 1, Lens: []int64{}, Runs: [][3]int{{0, 1, 1}}}},
		{"others, fewer", chunks{1, []int64{4, 6}, []reassemble.ChunkState{d, d}}, chunks{1, []int64{4}, []reassemble.ChunkState{a}},
			webChunks{Per: 1, Reset: true, Lens: []int64{4}, Runs: [][3]int{{0, 1, 2}}}},
		{"merged", chunks{1, []int64{4, 6}, []reassemble.ChunkState{d, w}}, chunks{2, []int64{6}, []reassemble.ChunkState{a}},
			webChunks{Per: 2, Reset: true, Lens: []int64{6}, Runs: [][3]int{{0, 1, 2}}}},
	} {
		of := func(c chunks) reassemble.TaskChunks {
			return reassemble.TaskChunks{Per: c.per, Ends: c.ends, States: c.states}
		}
		if got := changedChunks(of(tt.old), of(tt.now)); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: %+v, want %+v", tt.name, got, tt.want)
		}
		// The same of a delta.
		old, now, want := of(tt.old), of(tt.now), tt.want
		now.BaseSize, now.Windows, now.Kept = 50, []reassemble.ChunkWindow{{Off: 3, Len: 7, Anchors: 2}}, []int64{0, -1, 5}
		if want.Kept = [][2]int64{{0, 0}, {2, 5}}; want.Reset {
			want.BaseSize, want.Windows = 50, [][3]int64{{3, 7, 2}}
		} else {
			old.Windows, old.Kept, want.Kept = now.Windows, []int64{0, -1, -1}, [][2]int64{{2, 5}}
		}
		if got := changedChunks(old, now); !reflect.DeepEqual(got, want) {
			t.Errorf("%s, a delta: %+v, want %+v", tt.name, got, want)
		}
		// And of a pack.
		old, now, want = of(tt.old), of(tt.now), tt.want
		now.Packed = []reassemble.PackedCell{{Delta: 4, Kept: 1}, {}, {Alone: 1, Whole: 2, Tried: 3}}
		if want.Packed = [][6]int64{{0, 4, 1, 0, 0, 0}, {2, 0, 0, 1, 2, 3}}; !want.Reset {
			old.Packed, want.Packed = []reassemble.PackedCell{{Delta: 4, Kept: 1}, {}, {Alone: 1}}, [][6]int64{{2, 0, 0, 1, 2, 3}}
		}
		if got := changedChunks(old, now); !reflect.DeepEqual(got, want) {
			t.Errorf("%s, a pack: %+v, want %+v", tt.name, got, want)
		}
	}
}

// TestServeChunks follows a tar as it is stored: the files read are shown before the rest has
// come, and the task goes once it ends.
func TestServeChunks(t *testing.T) {
	d := &drops{a: reassemble.New(memstore.New(), builtin.Registry(), reassemble.WithProgressMin(1))}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { d.serveChunks(t.Context(), w, r) }))
	defer srv.Close()
	res, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if ct := res.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type %q", ct)
	}
	lines := bufio.NewScanner(res.Body)
	lines.Buffer(nil, 1<<20)
	next := func() (ev chunksEvent) {
		t.Helper()
		for lines.Scan() {
			if b, ok := strings.CutPrefix(lines.Text(), "data: "); ok {
				if err := json.Unmarshal([]byte(b), &ev); err != nil {
					t.Fatal(err)
				}
				return ev
			}
		}
		t.Fatalf("the stream ended: %v", lines.Err())
		return ev
	}

	var tarred bytes.Buffer
	tw := tar.NewWriter(&tarred)
	for i, name := range []string{"a", "b", "a again", "c"} {
		b := bytes.Repeat([]byte{"xyxz"[i]}, 700<<10)
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b))}); err != nil {
			t.Fatal(err)
		}
		tw.Write(b)
	}
	tw.Close()
	pr, pw := io.Pipe()
	ended := make(chan error, 1)
	go func() {
		_, err := d.a.Ingest(context.Background(), pr, reassemble.Hint{Path: "x.tar"})
		pr.CloseWithError(err)
		ended <- err
	}()
	half := tarred.Len() / 2
	go func() {
		pw.Write(tarred.Bytes()[:half+(2<<20)/2])
	}()

	var id uint64
	var states []int
	apply := func(ev chunksEvent) {
		for _, c := range ev.Tasks {
			if c.Op != "analyze" || c.Name != "tar@1" && !strings.HasPrefix(c.Name, "tar@") {
				continue
			}
			if id = c.ID; c.Reset {
				states = nil
			}
			states = append(states, make([]int, c.From+len(c.Lens)-len(states))...)
			for _, r := range c.Runs {
				for i := range r[1] {
					states[r[0]+i] = r[2]
				}
			}
		}
	}
	const done = int(reassemble.ChunkDone)
	for n := 0; n < 3; n = len(slices.DeleteFunc(slices.Clone(states), func(s int) bool { return s != done })) {
		apply(next())
	}
	select {
	case err := <-ended:
		t.Fatalf("the tar ended before it had come: %v", err)
	default:
	}
	go func() {
		pw.Write(tarred.Bytes()[half+(2<<20)/2:])
		pw.Close()
	}()
	for ev := next(); !slices.Contains(ev.Gone, id); ev = next() {
		apply(ev)
	}
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
}
