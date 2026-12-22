package reassemble_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestBuildsShared checks that reads at random of an object that is built share its build:
// those at once one build, those after it the build kept, the costliest for its size kept
// longest.
func TestBuildsShared(t *testing.T) {
	const size = 64 << 10
	tests := []struct {
		name  string
		cache int64
		// steps: "dear" or "cheap" reads that base through a target, "dear*4" four at once,
		// "cache=N" sets the cache at run time
		steps []string
		want  map[string]int64 // builds of each base
	}{
		{"at once", 0, []string{"dear*4"}, map[string]int64{"dear": 1}},
		{"none kept", 0, []string{"dear", "dear"}, map[string]int64{"dear": 2}},
		{"kept", 1 << 20, []string{"dear", "dear", "dear"}, map[string]int64{"dear": 1}},
		{"over the cache", size - 1, []string{"dear", "dear"}, map[string]int64{"dear": 2}},
		{"cache cut at run time", 1 << 20, []string{"dear", "cache=0", "dear"}, map[string]int64{"dear": 2}},
		{"cache raised at run time", 0, []string{"dear", "cache=1048576", "dear", "dear"}, map[string]int64{"dear": 2}},
		// room for one: the cheap base goes, though the dear one was read longer ago
		{"costliest stays", size + size/2, []string{"dear", "cheap", "dear", "cheap"}, map[string]int64{"dear": 1, "cheap": 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			reg := reassemble.NewRegistry()
			bases := map[string]*countOp{
				"dear":  {name: "dear", speed: 1e3},
				"cheap": {name: "cheap", speed: 1e9},
			}
			targets := map[string]reassemble.Hash{}
			for name, op := range bases {
				if err := reg.RegisterOp(op); err != nil {
					t.Fatal(err)
				}
				content := fill(op.seed(), size)
				bh := putRecipe(t, st, op.ID(), content, json.RawMessage("{}"))
				flipped := make([]byte, size)
				for i, c := range content {
					flipped[i] = ^c
				}
				targets[name] = putRecipe(t, st, flipAtOp{}.ID(), flipped, json.RawMessage("{}"),
					reassemble.InputSpec{Ref: &reassemble.Ref{ID: bh, Size: size}})
			}
			if err := reg.RegisterOp(flipAtOp{}); err != nil {
				t.Fatal(err)
			}
			a := newArchive(t, st, reg, reassemble.WithBuildCache(tt.cache))
			for _, step := range tt.steps {
				if v, ok := strings.CutPrefix(step, "cache="); ok {
					n, _ := strconv.ParseInt(v, 10, 64)
					if err := a.SetBuildCache(n); err != nil {
						t.Fatal(err)
					}
					if got := a.BuildCache(); got.Max != n || got.Kept > n {
						t.Errorf("after %s: %+v", step, got)
					}
					continue
				}
				name, k := step, 1
				if b, n, ok := strings.Cut(step, "*"); ok {
					name, k = b, int(n[0]-'0')
				}
				build := func() error { return a.Build(context.Background(), targets[name], io.Discard) }
				gate := make(chan struct{})
				bases["dear"].gate, bases["cheap"].gate = gate, gate
				if k == 1 {
					close(gate)
					if err := build(); err != nil {
						t.Fatal(err)
					}
					continue
				}
				errs := make(chan error, k)
				for range k {
					go func() { errs <- build() }()
				}
				time.Sleep(100 * time.Millisecond) // every reader attached, the build held at the gate
				close(gate)
				for range k {
					if err := <-errs; err != nil {
						t.Fatal(err)
					}
				}
			}
			for name, op := range bases {
				if got := op.builds.Load(); got != tt.want[name] {
					t.Errorf("%s built %d times, want %d", name, got, tt.want[name])
				}
			}
		})
	}
}

// countOp builds fill(seed, size), counting its builds, each once gate is closed; its speed
// sets what the planner estimates it costs.
type countOp struct {
	name   string
	speed  float64
	gate   chan struct{}
	builds atomic.Int64
}

func (o *countOp) seed() byte                 { return byte(len(o.name)) }
func (o *countOp) ID() reassemble.OpID        { return reassemble.OpID{Name: o.name, Version: 1} }
func (o *countOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: o.speed} }
func (o *countOp) Check(json.RawMessage, []int64, int64) error {
	return nil
}

func (o *countOp) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, size int64, w io.Writer) error {
	o.builds.Add(1)
	<-o.gate
	_, err := w.Write(fill(o.seed(), int(size)))
	return err
}

// flipAtOp is its one input inverted, read at random from the end.
type flipAtOp struct{}

func (flipAtOp) ID() reassemble.OpID                         { return reassemble.OpID{Name: "flip", Version: 1} }
func (flipAtOp) Estimate() reassemble.Speed                  { return reassemble.Speed{Throughput: 1e9} }
func (flipAtOp) Check(json.RawMessage, []int64, int64) error { return nil }

func (flipAtOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	ra, err := inputs[0].ReaderAt()
	if err != nil {
		return err
	}
	b := make([]byte, size)
	for off := size; off > 0; off -= 4096 {
		lo := max(off-4096, 0)
		if _, err := ra.ReadAt(b[lo:off], lo); err != nil {
			return fmt.Errorf("at %d: %w", lo, err)
		}
	}
	for i := range b {
		b[i] = ^b[i]
	}
	_, err = w.Write(b)
	return err
}
