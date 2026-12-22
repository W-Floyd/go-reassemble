package reassemble

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"sync"
	"testing"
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
		if _, err := g.ReadAt(b, 0); err != nil {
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
