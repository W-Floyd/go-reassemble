package reassemble_test

import (
	"bytes"
	"context"
	"fmt"
	"math/big"
	"slices"
	"sync"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// triedStore calls tried as each blob's searches are looked up, and put as a recipe is stored.
type triedStore struct {
	*memstore.Store
	tried, put func()
}

func (s triedStore) Tried(h reassemble.Hash, kind string) ([]string, error) {
	s.tried()
	return s.Store.Tried(h, kind)
}

func (s triedStore) PutRecipe(r *reassemble.Recipe) (reassemble.Hash, error) {
	s.put()
	return s.Store.PutRecipe(r)
}

// TestPackPlanning: pack counts the blobs it has planned as a task of its own, before it
// starts packing and so before any delta is stored.
func TestPackPlanning(t *testing.T) {
	const n = 300
	reg := reassemble.NewRegistry()
	if err := reg.RegisterOp(splice.Op{}); err != nil {
		t.Fatal(err)
	}
	reg.SetDiffer(spliceDiffer{})
	var (
		a       *reassemble.Archive
		mu      sync.Mutex
		seen    []int64 // planned, as blobs were looked up while planning
		planned int64   // when the first delta was stored
		phases  []string
		stored  int
	)
	of := func(kind string) (done, total int64, ok bool) {
		for _, ts := range a.Tasks() {
			if ts.Kind == kind {
				return ts.Done, ts.Total, true
			}
		}
		return 0, 0, false
	}
	st := triedStore{memstore.New(), func() {
		mu.Lock()
		defer mu.Unlock()
		if done, total, ok := of("planning"); ok {
			seen = append(seen, done)
			if _, _, packing := of("packing"); packing || total != n {
				t.Errorf("planning %d blobs of %d, packing %v", total, n, packing)
			}
		}
	}, func() {
		mu.Lock()
		defer mu.Unlock()
		if stored++; stored == 1 && len(seen) > 0 {
			planned = slices.Max(seen)
		}
	}}
	a = newArchive(t, st, reg, reassemble.WithConcurrency(4), reassemble.WithDeltaMin(1), reassemble.WithObserver(func(e reassemble.Event) {
		if p, ok := e.(reassemble.Phase); ok {
			mu.Lock()
			phases = append(phases, fmt.Sprintf("%s %d %s", p.Op, p.Total, p.Unit))
			mu.Unlock()
		}
	}))
	base := planNoise(1, 4<<10)
	var size int64
	for i := range n { // pairs at one path, each the base with a tail of its own
		b := append(slices.Clone(base), planNoise(uint64(i+2), 64)...)
		size += int64(len(b))
		if err := st.AddPath(fmt.Sprintf("dir%c%c/f", 'a'+i/2/26, 'a'+i/2%26), st.PutBlob(b).ID); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := a.Pack(context.Background())
	if err != nil || rep.Deltas == 0 {
		t.Fatalf("%+v, %v", rep, err)
	}
	if want := []string{fmt.Sprintf("planning %d blobs", n), fmt.Sprintf("packing %d ", size)}; !slices.Equal(phases, want) {
		t.Errorf("phases %q, want %q", phases, want)
	}
	if len(seen) != n || planned < n/2 {
		t.Errorf("%d blobs planned, %d counted before the first delta; want %d, most", len(seen), planned, n)
	}
}

// TestPackPlanOrder: the plan is the same whatever the number of workers. Two blobs at one
// path are ordered if either is small enough to have bases by path, or one between them is,
// in edges few to a blob.
func TestPackPlanOrder(t *testing.T) {
	const n = 1500
	st, reg := memstore.New(), reassemble.NewRegistry()
	reg.SetDiffer(spliceDiffer{})
	var blobs []reassemble.Hash
	sizes, keys := map[reassemble.Hash]int64{}, map[reassemble.Hash][]string{}
	for i := range n {
		d := st.PutBlob(planNoise(uint64(i), 16+i%97))
		blobs = append(blobs, d.ID)
		if sizes[d.ID] = d.Size; i%3 != 0 {
			sizes[d.ID] = 64 << 10 // found by content alone
		}
		keys[d.ID] = []string{fmt.Sprintf("k%d", i%41), fmt.Sprintf("l%d", i%59)}
	}
	pairs := make([][]int, n)
	for i, x := range blobs {
		for j := i + 1; j < n; j++ {
			y := blobs[j]
			if (i%41 == j%41 || i%59 == j%59) && min(sizes[x], sizes[y]) < 64<<10 {
				pairs[i] = append(pairs[i], j)
			}
		}
	}
	after := func(next [][]int) []string { // all that wait on each, through others too
		sets, out := make([]*big.Int, n), make([]string, n)
		for i := n - 1; i >= 0; i-- {
			sets[i] = new(big.Int)
			for _, j := range next[i] {
				sets[i].Or(sets[i], sets[j]).SetBit(sets[i], j, 1)
			}
			out[i] = sets[i].Text(62)
		}
		return out
	}
	var want string
	for _, workers := range []int{1, 2, 16} {
		next, waits, chains, err := newArchive(t, st, reg, reassemble.WithConcurrency(workers)).PlanPack(context.Background(), blobs, sizes, keys)
		if err != nil {
			t.Fatal(err)
		}
		edges := 0
		for _, js := range next {
			slices.Sort(js) // they come in the order of the keys' map
			edges += len(js)
		}
		if !slices.Equal(after(next), after(pairs)) {
			t.Errorf("%d workers: blobs wait for others than those they may pair with", workers)
		}
		if edges > 4*n {
			t.Errorf("%d edges for %d blobs", edges, n)
		}
		got := fmt.Sprint(next, waits, chains)
		if want == "" {
			want = got
		}
		if got != want {
			t.Errorf("%d workers plan otherwise than one", workers)
		}
	}
}

// spliceDiffer makes a delta of a target that starts as its base does.
type spliceDiffer struct{}

func (spliceDiffer) Op() reassemble.OpID { return splice.ID }

func (spliceDiffer) Diff(base, target []byte) ([]byte, any, error) {
	n := 0
	for n < min(len(base), len(target)) && base[n] == target[n] {
		n++
	}
	return bytes.Clone(target[n:]), splice.Params{Segments: []splice.Segment{{0, 0, int64(n)}, {1, 0, int64(len(target) - n)}}}, nil
}
