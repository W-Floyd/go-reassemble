package reassemble_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// lookCounter counts LookupForPlan calls, passing on what the archive's cache needs.
type lookCounter struct {
	reassemble.Store
	n atomic.Int64
}

func (c *lookCounter) LookupForPlan(hs []reassemble.Hash) (map[reassemble.Hash]int64, map[reassemble.Hash][]*reassemble.Recipe, error) {
	c.n.Add(1)
	return c.Store.(reassemble.PlanLookup).LookupForPlan(hs)
}

func (c *lookCounter) Generation() (reassemble.Generation, error) {
	return c.Store.(reassemble.Generationer).Generation()
}

// changing is a lookCounter of a store that says what changed.
type changing struct {
	*lookCounter
	reassemble.PlanChanger
}

func (c changing) Generation() (reassemble.Generation, error) { return c.PlanChanger.Generation() }

// TestPlanCacheFollowsTheStore changes a store step by step, through the archive's store,
// another store open on the same directory (another process, to SQLite), and a batch rolled
// back, and after each step plans as an archive keeping no lookups does: a cached lookup is
// never served past a change.
func TestPlanCacheFollowsTheStore(t *testing.T) {
	ctx := context.Background()
	stores := []struct {
		name string
		open func(t *testing.T) (st, other reassemble.Store)
	}{
		{"memstore", func(*testing.T) (reassemble.Store, reassemble.Store) { st := memstore.New(); return st, st }},
		{"fsstore", func(t *testing.T) (reassemble.Store, reassemble.Store) {
			dir := t.TempDir()
			st, err := fsstore.Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			other, err := fsstore.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { other.Close(); st.Close() })
			return st, other
		}},
	}
	for _, s := range stores {
		t.Run(s.name, func(t *testing.T) {
			st, other := s.open(t)
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(catOp{}); err != nil {
				t.Fatal(err)
			}
			lc := &lookCounter{Store: st}
			cached := newArchive(t, changing{lc, st.(reassemble.PlanChanger)}, reg)
			fresh := newArchive(t, st, reg, reassemble.WithPlanCache(0))

			a := putBlob(t, st, []byte("aaaa"))
			x := catRecipe(t, st, []byte("Xaaaa"), reassemble.InputSpec{Data: []byte("X")}, reassemble.RefTo(a.ID, a.Size))
			if _, err := st.PutRecipe(x); err != nil {
				t.Fatal(err)
			}
			y := catRecipe(t, st, []byte("Yaaaa"), reassemble.InputSpec{Data: []byte("Y")}, reassemble.RefTo(a.ID, a.Size))
			z := catRecipe(t, st, []byte("Zaaaa"), reassemble.InputSpec{Data: []byte("Z")}, reassemble.RefTo(a.ID, a.Size))
			buildable := func(a *reassemble.Archive, h reassemble.Hash) bool {
				r, _, err := a.Open(ctx, h)
				if err == nil {
					r.Close()
				}
				return err == nil
			}
			errFail := errors.New("roll back")
			steps := []struct {
				name   string
				change func(t *testing.T) error
			}{
				{"as stored", func(*testing.T) error { return nil }},
				{"input blob deleted", func(*testing.T) error { return st.TrashBlob(a.ID, "test") }},
				{"input blob stored again", func(t *testing.T) error { putBlob(t, st, []byte("aaaa")); return nil }},
				{"deleted by another process", func(*testing.T) error { return other.TrashBlob(a.ID, "test") }},
				{"stored by another process", func(t *testing.T) error { putBlob(t, other, []byte("aaaa")); return nil }},
				{"recipe added by another process", func(*testing.T) error { _, err := other.PutRecipe(y); return err }},
				{"deleted in a batch rolled back", func(t *testing.T) error {
					b, ok := st.(reassemble.Batcher)
					if !ok {
						return nil
					}
					err := b.Batch(func() error {
						if _, err := st.PutRecipe(z); err != nil {
							return err
						}
						if !buildable(fresh, z.Target.ID) {
							t.Error("a recipe put in the batch does not plan in it")
						}
						if err := st.TrashBlob(a.ID, "test"); err != nil {
							return err
						}
						if buildable(fresh, x.Target.ID) {
							t.Error("an input deleted in the batch still plans in it")
						}
						check(t, ctx, cached, fresh, x.Target.ID, "inside the batch")
						return errFail
					})
					if !errors.Is(err, errFail) {
						return err
					}
					if buildable(fresh, z.Target.ID) || !buildable(fresh, x.Target.ID) {
						t.Error("the batch rolled back still shows in plans")
					}
					return nil
				}},
			}
			for _, step := range steps {
				if err := step.change(t); err != nil {
					t.Fatalf("%s: %v", step.name, err)
				}
				for _, h := range []reassemble.Hash{x.Target.ID, y.Target.ID} {
					check(t, ctx, cached, fresh, h, step.name)
				}
			}

			// Preloaded, an object plans with no lookups until its blobs or recipes, or those it
			// is built from, change: this process's writes of others' are not such a change, nor
			// anyone's pins and notes.
			if err := cached.Preload(ctx, x.Target.ID, y.Target.ID); err != nil {
				t.Fatal(err)
			}
			for _, s := range []reassemble.Store{st, other} {
				if err := s.Pin("reader", []reassemble.Hash{x.Target.ID}, time.Now().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
				if err := s.AddNote("ns", []string{"note"}); err != nil {
					t.Fatal(err)
				}
			}
			putBlob(t, st, []byte("another"))
			n := lc.n.Load()
			for _, h := range []reassemble.Hash{x.Target.ID, y.Target.ID} {
				r, _, err := cached.Open(ctx, h)
				if err != nil {
					t.Fatal(err)
				}
				r.Close()
			}
			if got := lc.n.Load() - n; got != 0 {
				t.Errorf("preloaded objects planned with %d lookups, want none", got)
			}
		})
	}
}

// check plans h in both archives: buildable in one and not the other means the cached one
// planned from what the store no longer says.
func check(t *testing.T, ctx context.Context, cached, fresh *reassemble.Archive, h reassemble.Hash, step string) {
	t.Helper()
	open := func(a *reassemble.Archive) error {
		r, _, err := a.Open(ctx, h)
		if err == nil {
			r.Close()
		}
		return err
	}
	if c, f := open(cached), open(fresh); (c == nil) != (f == nil) {
		t.Errorf("%s: %s plans with error %v, fresh %v", step, h, c, f)
	}
}

// slowLookups is a store whose LookupForPlan takes a while, recording the most at once.
type slowLookups struct {
	reassemble.Store
	now, most atomic.Int64
}

func (s *slowLookups) LookupForPlan(hs []reassemble.Hash) (map[reassemble.Hash]int64, map[reassemble.Hash][]*reassemble.Recipe, error) {
	n := s.now.Add(1)
	defer s.now.Add(-1)
	for m := s.most.Load(); n > m && !s.most.CompareAndSwap(m, n); m = s.most.Load() {
	}
	time.Sleep(5 * time.Millisecond)
	return s.Store.(reassemble.PlanLookup).LookupForPlan(hs)
}

// TestPlanLookupsBounded checks plans made at once look up in the store a few at a time.
func TestPlanLookupsBounded(t *testing.T) {
	st := memstore.New()
	reg := reassemble.NewRegistry()
	if err := reg.RegisterOp(catOp{}); err != nil {
		t.Fatal(err)
	}
	var hs []reassemble.Hash
	for i := range 32 {
		b := putBlob(t, st, []byte{byte(i), 'b'})
		r := catRecipe(t, st, []byte{'X', byte(i), 'b'}, reassemble.InputSpec{Data: []byte("X")}, reassemble.RefTo(b.ID, b.Size))
		if _, err := st.PutRecipe(r); err != nil {
			t.Fatal(err)
		}
		hs = append(hs, r.Target.ID)
	}
	sl := &slowLookups{Store: st}
	a := newArchive(t, sl, reg)
	var g errgroup.Group
	for _, h := range hs {
		g.Go(func() error { _, err := a.Plan(h); return err })
	}
	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}
	if m := sl.most.Load(); m > 4 || m < 2 {
		t.Errorf("%d plans looked up at once, want 2 to 4", m)
	}
}
