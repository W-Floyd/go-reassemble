package reassemble

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// tempStore gives temporary files in memory that fail once discarded, as fsstore's do.
type tempStore struct{ Store }

func (tempStore) CreateTemp() (TempFile, error) { return &memTemp{}, nil }

type memTemp struct {
	mu   sync.Mutex
	b    []byte
	done bool
}

func (m *memTemp) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.done {
		return 0, os.ErrClosed
	}
	m.b = append(m.b, p...)
	return len(p), nil
}

func (m *memTemp) ReadAt(p []byte, off int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.done {
		return 0, os.ErrClosed
	}
	return bytes.NewReader(m.b).ReadAt(p, off)
}

func (m *memTemp) Discard() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.done = true
	return nil
}

// bytesOp builds its params' bytes.
type bytesOp struct{}

func (bytesOp) ID() OpID                                    { return OpID{Name: "bytes", Version: 1} }
func (bytesOp) Estimate() Speed                             { return Speed{Throughput: 1e9} }
func (bytesOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (bytesOp) Build(_ context.Context, _ Env, p json.RawMessage, _ []Input, _ int64, w io.Writer) error {
	var b []byte
	if err := json.Unmarshal(p, &b); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

// TestSharedBuildPins checks a shared build's file stays for every reader holding it: one
// letting go twice does not let go of another's hold, and a build closed under its readers
// is discarded only once they let go.
func TestSharedBuildPins(t *testing.T) {
	content := bytes.Repeat([]byte("pinned "), 100)
	p, _ := json.Marshal(content)
	n := &node{hash: Hash{1}, size: int64(len(content)), recipe: &Recipe{Op: "bytes@1", Params: p}, op: bytesOp{}}
	read := func(g *growing) error {
		b := make([]byte, len(content))
		if _, err := g.reader(context.Background()).ReadAt(b, 0); err != nil {
			return err
		}
		if !bytes.Equal(b, content) {
			t.Error("read wrong bytes")
		}
		return nil
	}
	ctx := context.Background()
	for _, tt := range []struct {
		name  string
		close func(a *Archive, g *growing, first func() error)
	}{
		{"one lets go twice", func(_ *Archive, _ *growing, first func() error) { first(); first() }},
		{"closed under its readers", func(a *Archive, g *growing, first func() error) { g.close() }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := &Archive{store: tempStore{}, archive: &archive{}}
			g, first, err := a.attach(ctx, n, true)
			if err != nil {
				t.Fatal(err)
			}
			g2, second, _ := a.attach(ctx, n, false)
			if g2 != g {
				t.Fatal("not shared")
			}
			if err := read(g); err != nil { // built whole
				t.Fatal(err)
			}
			tt.close(a, g, first)
			if err := read(g2); err != nil {
				t.Errorf("the other reader's read: %v", err)
			}
			first()
			second()
			g.mu.Lock()
			defer g.mu.Unlock()
			if g.readers != 0 || !g.discarding {
				t.Errorf("left %d readers, discarding %v", g.readers, g.discarding)
			}
		})
	}
}

// readOp is its input, read at random, once gate, if any, is closed.
type readOp struct {
	bytesOp
	gate <-chan struct{}
}

func (o readOp) Build(_ context.Context, _ Env, _ json.RawMessage, in []Input, size int64, w io.Writer) error {
	if o.gate != nil {
		<-o.gate
	}
	ra, err := in[0].ReaderAt()
	if err != nil {
		return err
	}
	_, err = io.Copy(w, io.NewSectionReader(ra, 0, size))
	return err
}

// stuckOp builds nothing until its context ends.
type stuckOp struct{ bytesOp }

func (stuckOp) Build(ctx context.Context, _ Env, _ json.RawMessage, _ []Input, _ int64, _ io.Writer) error {
	<-ctx.Done()
	return ctx.Err()
}

// TestSharedBuildCycles reads objects by plans that, each finite, build one object from
// another by turns: no build waits for itself through those it reads, whoever started them.
// One waiting for a build that is stuck ends with its reader or its own close, and is logged.
func TestSharedBuildCycles(t *testing.T) {
	content := bytes.Repeat([]byte("cycle "), 100)
	size := int64(len(content))
	params, _ := json.Marshal(content)
	leaf := func(h byte) *node {
		return &node{hash: Hash{h}, size: size, recipe: &Recipe{Op: "bytes@1", Params: params}, op: bytesOp{}}
	}
	stuck := func(h byte) *node {
		return &node{hash: Hash{h}, size: size, recipe: &Recipe{Op: "stuck@1"}, op: stuckOp{}}
	}
	from := func(h byte, gate <-chan struct{}, in *node) *node {
		return &node{hash: Hash{h}, size: size, recipe: &Recipe{Op: "read@1", Inputs: []InputSpec{RefTo(in.hash, size)}}, op: readOp{gate: gate}, inputs: []*node{in}}
	}
	const w, x, y = 1, 2, 3
	gate := func() chan struct{} { return make(chan struct{}) }
	for _, tt := range []struct {
		name  string
		plans func(gate <-chan struct{}) []*node // read at once, before gate is closed
		// stuck: they end only when cancelled ("cancel") or closed ("close")
		stuck string
	}{
		{"itself", func(g <-chan struct{}) []*node { return []*node{from(w, g, from(x, nil, leaf(w)))} }, ""},
		{"itself, through two", func(g <-chan struct{}) []*node { return []*node{from(w, g, from(x, nil, from(y, nil, leaf(w))))} }, ""},
		{"two, each from the other", func(g <-chan struct{}) []*node {
			return []*node{from(w, g, from(x, nil, leaf(y))), from(x, g, from(w, nil, leaf(y)))}
		}, ""},
		{"three, in a ring", func(g <-chan struct{}) []*node {
			return []*node{from(w, g, from(x, nil, leaf(9))), from(x, g, from(y, nil, leaf(9))), from(y, g, from(w, nil, leaf(9)))}
		}, ""},
		{"stuck, cancelled", func(g <-chan struct{}) []*node { return []*node{from(w, g, stuck(x)), stuck(x)} }, "cancel"},
		{"stuck, closed", func(g <-chan struct{}) []*node { return []*node{from(w, g, stuck(x)), stuck(x)} }, "close"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := &Archive{store: tempStore{}, archive: &archive{}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			g := gate()
			plans := tt.plans(g)
			errs := make(chan error, len(plans))
			var gs []*growing
			for _, n := range plans {
				gr, release, err := a.attach(ctx, n, true)
				if err != nil {
					t.Fatal(err)
				}
				gs = append(gs, gr)
				go func() {
					defer release()
					b := make([]byte, size)
					_, err := gr.reader(ctx).ReadAt(b, 0)
					if err == nil && !bytes.Equal(b, content) {
						err = io.ErrUnexpectedEOF
					}
					errs <- err
				}()
			}
			close(g)
			if tt.stuck != "" {
				for len(a.builds.waiting()) < 2 || !strings.Contains(a.builds.waiting()[0], " reads "+Hash{x}.String()) {
					time.Sleep(time.Millisecond) // until w reads x
				}
			}
			switch tt.stuck {
			case "cancel":
				cancel()
			case "close": // w alone, which reads x, which goes on
				closed := make(chan struct{})
				go func() { gs[0].close(); close(closed) }()
				select {
				case <-closed:
				case <-time.After(10 * time.Second):
					t.Fatal("close waits for the build w reads")
				}
				if err := <-errs; err == nil {
					t.Error("read what was not built")
				}
				cancel()
				plans = plans[1:]
			}
			for range plans {
				select {
				case err := <-errs:
					if (err != nil) != (tt.stuck != "") {
						t.Errorf("read: %v", err)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("still reading: %s", strings.Join(a.builds.waiting(), "; "))
				}
			}
		})
	}
}

// TestSharedBuildEvictions lets go, in builds still going, of what they read, with no room to keep
// it: what goes for it may be the build letting go, or one letting go of something at the same time,
// and none may wait for its end.
func TestSharedBuildEvictions(t *testing.T) {
	content := bytes.Repeat([]byte("evict "), 100)
	size := int64(len(content))
	params, _ := json.Marshal(content)
	for _, tt := range []struct {
		name   string
		builds int
	}{{"itself", 1}, {"each other", 2}, {"many", 16}} {
		t.Run(tt.name, func(t *testing.T) {
			a := &Archive{store: tempStore{}, archive: &archive{}}
			a.builds.max = size*int64(tt.builds) + size/2 // the builds let go of, but not what they read
			gate := make(chan struct{})
			var gs []*growing
			for i := range tt.builds {
				in := &node{hash: Hash{1, byte(i)}, size: size, cost: 1e9, recipe: &Recipe{Op: "bytes@1", Params: params}, op: bytesOp{}}
				g, release, err := a.attach(context.Background(), &node{hash: Hash{2, byte(i)}, size: size, recipe: &Recipe{Op: "read@1", Inputs: []InputSpec{RefTo(in.hash, size)}}, op: readOp{gate: gate}, inputs: []*node{in}}, true)
				if err != nil {
					t.Fatal(err)
				}
				gs = append(gs, g)
				release() // no one reads it: it is kept, for now, still building
			}
			close(gate)
			for i, g := range gs {
				select {
				case <-g.ended:
				case <-time.After(10 * time.Second):
					t.Fatalf("build %d waits for its own end", i)
				}
			}
			if err := a.dropKept(); err != nil {
				t.Error(err)
			}
			for i, g := range gs {
				g.mu.Lock()
				if !g.discarding || g.readers != 0 {
					t.Errorf("build %d: discarding %v, %d readers, after dropKept", i, g.discarding, g.readers)
				}
				g.mu.Unlock()
			}
		})
	}
}

// TestStallLogged checks a pass logs which build waits for which, once nothing has moved for
// long enough, and nothing while something does.
func TestStallLogged(t *testing.T) {
	x := &sharedBuild{h: Hash{2}, g: &growing{size: 10}, refs: 2}
	w := &sharedBuild{h: Hash{1}, g: &growing{size: 10, written: 3}, refs: 1, waits: map[*sharedBuild]int{x: 1}}
	for _, tt := range []struct {
		name  string
		moves bool
		m     map[Hash]*sharedBuild
		want  int
	}{
		{"stalled", false, map[Hash]*sharedBuild{w.h: w, x.h: x}, 1},
		{"moving", true, map[Hash]*sharedBuild{w.h: w, x.h: x}, 0},
		{"no builds", false, nil, 0},
	} {
		var logs []string
		a := &Archive{archive: &archive{}}
		a.logf = func(f string, args ...any) { logs = append(logs, fmt.Sprintf(f, args...)) }
		a.builds.m = tt.m
		var s stallWatch
		s.after = time.Minute
		s.check(a, "packing")
		for range 3 { // each a minute on, but logged again only a minute after the last
			if tt.moves {
				x.g.written++
			}
			if len(logs) == 0 {
				s.since = s.since.Add(-2 * time.Minute)
			}
			s.check(a, "packing")
		}
		if len(logs) != tt.want || tt.want > 0 && !strings.Contains(logs[0], w.h.String()+" (3 of 10 bytes, 1 readers, 0 of them builds) reads "+x.h.String()) {
			t.Errorf("%s: logged %q, want %d", tt.name, logs, tt.want)
		}
	}
}
