package reassemble_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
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
	read       func(reassemble.Hash) // as an object's recipes are
}

func (s triedStore) Recipes(h reassemble.Hash) ([]*reassemble.Recipe, error) {
	s.read(h)
	return s.Store.Recipes(h)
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
// starts packing and so before any delta is stored. It says what path each delta's target has
// without reading its container's recipe, and stops while it looks for deltas to rechunk.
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
		tar     reassemble.Hash
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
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
	}, func(h reassemble.Hash) {
		if h == tar {
			t.Error("the container's recipe was read")
		}
	}}
	a = newArchive(t, st, reg, reassemble.WithConcurrency(4), reassemble.WithDeltaMin(1), reassemble.WithObserver(func(e reassemble.Event) {
		switch e := e.(type) {
		case reassemble.Phase:
			mu.Lock()
			phases = append(phases, fmt.Sprintf("%s %d %s", e.Op, e.Total, e.Unit))
			mu.Unlock()
			if e.Op == "finding rechunks" {
				cancel()
			}
		case reassemble.Delta:
			if !strings.HasPrefix(e.Path, "in/") {
				t.Errorf("delta of %s at %q", e.Target, e.Path)
			}
		}
	}))
	base := planNoise(1, 4<<10)
	var size int64
	var body []byte
	var parts []reassemble.InputSpec
	meta := &reassemble.Meta{Analyzer: "tar@1"}
	for i := range n { // pairs at one path, each the base with a tail of its own
		b := append(slices.Clone(base), planNoise(uint64(i+2), 64)...)
		size += int64(len(b))
		d := st.PutBlob(b)
		if err := st.AddPath(fmt.Sprintf("dir%c%c/f", 'a'+i/2/26, 'a'+i/2%26), d.ID); err != nil {
			t.Fatal(err)
		}
		body, parts = append(body, b...), append(parts, reassemble.RefTo(d.ID, d.Size))
		meta.Entries = append(meta.Entries, reassemble.Entry{Path: fmt.Sprintf("in/%d", i), Input: i})
	}
	r := spliced(t, st.Store, splice.ID, body, parts...)
	r.Meta = meta
	if _, err := st.Store.PutRecipe(r); err != nil {
		t.Fatal(err)
	}
	tar = r.Target.ID
	rep, err := a.Pack(ctx)
	if !errors.Is(err, context.Canceled) || rep.Deltas == 0 {
		t.Fatalf("%+v, %v", rep, err)
	}
	if want := []string{fmt.Sprintf("planning %d blobs", n), fmt.Sprintf("packing %d ", size), "finding rechunks 0 recipes"}; !slices.Equal(phases, want) {
		t.Errorf("phases %q, want %q", phases, want)
	}
	if len(seen) != n || planned < n/2 {
		t.Errorf("%d blobs planned, %d counted before the first delta; want %d, most", len(seen), planned, n)
	}
}

// A search cut short is not recorded as one in vain: the next pack searches again.
func TestPackCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, reg := memstore.New(), reassemble.NewRegistry()
	if err := reg.RegisterOp(splice.Op{}); err != nil {
		t.Fatal(err)
	}
	reg.SetDiffer(cancelDiffer{cancel: cancel})
	base := planNoise(1, 4<<10)
	for i := range 2 {
		d := st.PutBlob(append(slices.Clone(base), planNoise(uint64(i+2), 64)...))
		if err := st.AddPath("dir/f", d.ID); err != nil {
			t.Fatal(err)
		}
	}
	a := newArchive(t, st, reg, reassemble.WithConcurrency(1), reassemble.WithDeltaMin(1))
	if rep, err := a.Pack(ctx); !errors.Is(err, context.Canceled) || rep.Tried != 1 || rep.Deltas != 0 {
		t.Fatalf("cancelled: %+v, %v", rep, err)
	}
	if rep, err := a.Pack(context.Background()); err != nil || rep.Deltas != 1 || rep.Skipped != 0 {
		t.Errorf("packed again: %+v, %v; want 1 delta, none skipped", rep, err)
	}
}

// cancelDiffer is a spliceDiffer during whose diffs the pack is cancelled.
type cancelDiffer struct {
	spliceDiffer
	cancel func()
}

func (c cancelDiffer) Diff(base, target []byte) ([]byte, any, error) {
	c.cancel()
	return c.spliceDiffer.Diff(base, target)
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

// TestPackOutcomes: a pack says what became of each blob, and the next, that it was tried.
func TestPackOutcomes(t *testing.T) {
	st, reg := memstore.New(), reassemble.NewRegistry()
	if err := reg.RegisterOp(splice.Op{}); err != nil {
		t.Fatal(err)
	}
	reg.SetDiffer(spliceDiffer{})
	base := planNoise(1, 4<<10)
	for _, f := range []struct {
		path string
		b    []byte
	}{
		{"a/like", append(slices.Clone(base), planNoise(2, 64)...)}, {"a/like", append(slices.Clone(base), planNoise(3, 64)...)},
		{"b/unlike", planNoise(4, 4<<10)}, {"b/unlike", planNoise(5, 4<<10)},
		{"c/alone", planNoise(6, 4<<10)},
	} {
		if err := st.AddPath(f.path, st.PutBlob(f.b).ID); err != nil {
			t.Fatal(err)
		}
	}
	a := newArchive(t, st, reg, reassemble.WithDeltaMin(1))
	for i, want := range []reassemble.PackTotals{{Deltas: 1, Was: 4160, Now: 64, Whole: 4}, {Whole: 2, Tried: 2}} {
		if _, err := a.Pack(context.Background()); err != nil {
			t.Fatal(err)
		}
		var got *reassemble.PackTotals
		for _, e := range a.Ended() {
			if e.Kind == "packing" {
				got = e.Packed
			}
		}
		if got == nil || *got != want {
			t.Errorf("pack %d: %+v, want %+v", i+1, got, want)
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
