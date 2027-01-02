package reassemble

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

// unplanned is a store with nothing in it.
type unplanned struct{ depthStore }

func (unplanned) Identity() HashAlgo           { return HashBLAKE3 }
func (unplanned) BlobSize(Hash) (int64, error) { return 0, ErrNotFound }

// TestPassMemory has a pass work on no more at once than its memory holds, by size, and on all of them
// in the end.
func TestPassMemory(t *testing.T) {
	const mb = 1 << 20
	for _, tt := range []struct {
		name   string
		budget int64
		sizes  []int64
		most   int64 // at once
	}{
		{"two fit", 250 * mb, []int64{100 * mb, 100 * mb, 100 * mb, 100 * mb, 100 * mb, 100 * mb}, 2},
		{"each over all of it", 50 * mb, []int64{100 * mb, 100 * mb, 100 * mb}, 1},
		{"all fit", 1 << 40, []int64{100 * mb, 100 * mb, 100 * mb, 100 * mb}, 4},
		{"too small to weigh", 1 * mb, []int64{mb, mb, mb, mb}, 4},
		{"no more than an analyzer holds", 1024 * mb, []int64{1 << 40, 1 << 40, 1 << 40, 1 << 40}, 2},
		{"small ones go beside a large one", 100 * mb, []int64{100 * mb, mb, mb, mb}, 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := New(unplanned{}, NewRegistry(), WithConcurrency(4))
			defer a.Close()
			WithProgressEvery(time.Hour)(a)
			WithLogger(discardLog)(a)
			WithPassMemory(tt.budget)(a)
			var items []Hash
			sizes := map[Hash]int64{}
			for i, n := range tt.sizes {
				h := Hash{byte(i + 1)}
				items, sizes[h] = append(items, h), n
			}
			var now, most, all atomic.Int64
			if err := concurrently(t.Context(), a, "revising", items, func(h Hash) Hash { return h }, sizes, func(Hash) string { return "" }, func(*Archive, Hash, *progress, *idlePool) error {
				n := now.Add(1)
				for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
				}
				time.Sleep(50 * time.Millisecond)
				now.Add(-1)
				all.Add(1)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if most.Load() != tt.most || all.Load() != int64(len(items)) {
				t.Errorf("%d at once, %d in all, want %d and %d", most.Load(), all.Load(), tt.most, len(items))
			}
			if a.passMem.used != 0 {
				t.Errorf("%d bytes not given back", a.passMem.used)
			}
		})
	}
}

// TestPassMemoryStopped: what fails, or is stopped, while others wait for memory ends the pass.
func TestPassMemoryStopped(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		a := New(unplanned{}, NewRegistry(), WithConcurrency(4))
		defer a.Close()
		WithProgressEvery(time.Hour)(a)
		WithLogger(discardLog)(a)
		WithPassMemory(1)(a)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		items := []Hash{{1}, {2}, {3}}
		sizes := map[Hash]int64{{1}: 1 << 30, {2}: 1 << 30, {3}: 1 << 30}
		want := fmt.Errorf("failed")
		ran := atomic.Int64{}
		done := make(chan error, 1)
		go func() {
			done <- concurrently(ctx, a, "revising", items, func(h Hash) Hash { return h }, sizes, func(Hash) string { return "" }, func(*Archive, Hash, *progress, *idlePool) error {
				ran.Add(1)
				time.Sleep(20 * time.Millisecond)
				if cancelled {
					cancel()
					return ctx.Err()
				}
				return want
			})
		}()
		if cancelled {
			want = context.Canceled
		}
		select {
		case err := <-done:
			if err == nil || err.Error() != want.Error() || ran.Load() != 1 {
				t.Errorf("cancelled %v: %v, after %d; want %v, after 1", cancelled, err, ran.Load(), want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("cancelled %v: still waiting", cancelled)
		}
	}
}

type holdingOp struct{ depthSpliceOp }

func (holdingOp) ID() OpID { return OpID{Name: "hold", Version: 1} }

func (holdingOp) Holds(_ json.RawMessage, in []int64) int64 { return in[0] + 5 }

// TestBuildMemoryHeld: an op that holds its input does so while that is built.
func TestBuildMemoryHeld(t *testing.T) {
	blob := &node{hash: Hash{1}, size: 100, blob: true}
	over := func(op Op, in ...*node) *node {
		r := &Recipe{Op: "hold@1"}
		for _, n := range in {
			r.Inputs = append(r.Inputs, RefTo(n.hash, n.size))
		}
		return &node{hash: Hash{2}, size: 1000, recipe: r, op: op, inputs: in}
	}
	a := &Archive{store: unplanned{}, archive: &archive{reg: NewRegistry()}}
	for _, tt := range []struct {
		name string
		n    *node
		want int64
	}{
		{"a blob", blob, 0},
		{"one that streams", over(depthSpliceOp{}, blob), 0},
		{"one that holds", over(holdingOp{}, blob), 105},
		{"one that holds another", over(holdingOp{}, over(holdingOp{}, blob)), 1110},
		{"the most of its inputs", over(depthSpliceOp{}, over(holdingOp{}, blob), over(holdingOp{}, blob)), 105},
	} {
		if got := a.buildMemory(tt.n); got != tt.want {
			t.Errorf("%s: %d, want %d", tt.name, got, tt.want)
		}
	}
}

// weighed is a store of recipes, and of blobs of one size, that counts what is looked up.
type weighed struct {
	depthStore
	blob  int64
	looks *int
}

func (weighed) Identity() HashAlgo { return HashBLAKE3 }

func (weighed) Note(string) ([]string, error) { return nil, nil }

func (s weighed) BlobSize(h Hash) (int64, error) {
	*s.looks++
	if s.recipes[h] != nil {
		return 0, ErrNotFound
	}
	return s.blob, nil
}

// TestPassMemoryWeighs: what an object holds is found without looking up all that it is built from.
func TestPassMemoryWeighs(t *testing.T) {
	const mb = 1 << 20
	id := func(k byte, i int) Hash { return Hash{k, byte(i), byte(i >> 8)} }
	over := func(op string, n int, size int64, of func(int) Hash) []*Recipe {
		r := &Recipe{Op: op}
		for i := range n {
			r.Inputs = append(r.Inputs, RefTo(of(i), size))
		}
		return []*Recipe{r}
	}
	blob := func(i int) Hash { return id('b', i) }
	top := Hash{1}
	for _, tt := range []struct {
		name    string
		size    int64
		recipes map[Hash][]*Recipe
		blob    int64
		want    int64
		looks   int // at most
	}{
		{"too small to weigh", mb, nil, mb, 0, 0},
		{"a blob", 100 * mb, nil, 100 * mb, 100 * mb, 1},
		{"one that holds", 100 * mb, map[Hash][]*Recipe{top: over("hold@1", 1, 100*mb, blob)}, 100 * mb, 200*mb + 5, 2},
		{"cut from one that holds", 100 * mb, map[Hash][]*Recipe{
			top:     over("splice@1", 1, 300*mb, func(int) Hash { return Hash{2} }),
			Hash{2}: over("hold@1", 1, 300*mb, blob),
		}, 300 * mb, 400*mb + 5, 3},
		{"made of many small ones", 100 * mb, map[Hash][]*Recipe{top: over("splice@1", 20000, 5000, blob)}, 5000, 100 * mb, 1},
		{"made of many large ones", 100 * mb, map[Hash][]*Recipe{top: over("splice@1", 20000, 2*mb, blob)}, 2 * mb, 100 * mb, 1001},
		{"itself among its inputs", 100 * mb, map[Hash][]*Recipe{
			top:     over("splice@1", 1, 100*mb, func(int) Hash { return Hash{2} }),
			Hash{2}: over("splice@1", 1, 100*mb, func(int) Hash { return top }),
		}, 100 * mb, 100 * mb, 2},
		{"two inputs each built from the other", 100 * mb, map[Hash][]*Recipe{
			top:     over("splice@1", 2, 100*mb, func(i int) Hash { return Hash{byte(2 + i)} }),
			Hash{2}: over("splice@1", 1, 100*mb, func(int) Hash { return Hash{3} }),
			Hash{3}: over("splice@1", 1, 100*mb, func(int) Hash { return Hash{2} }),
		}, 100 * mb, 100 * mb, 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reg := NewRegistry()
			reg.RegisterOp(depthSpliceOp{})
			reg.RegisterOp(holdingOp{})
			sizes := map[Hash]int64{top: tt.size, {2}: tt.blob, {3}: tt.blob}
			for h, rs := range tt.recipes {
				rs[0].Target = Target{ID: h, Size: sizes[h]}
			}
			looks := 0
			a := New(weighed{depthStore{recipes: tt.recipes}, tt.blob, &looks}, reg)
			defer a.Close()
			WithPassMemory(1 << 40)(a)
			if got := a.passMemory(t.Context(), top, tt.size); got != tt.want || looks > tt.looks {
				t.Errorf("%d, in %d lookups; want %d, in at most %d", got, looks, tt.want, tt.looks)
			}
		})
	}
}
