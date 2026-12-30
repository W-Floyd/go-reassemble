package reassemble_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// lookStore counts the objects looked up by LookupForPlan.
type lookStore struct {
	*fsstore.Store
	n int
}

func (s *lookStore) BatchScope(fn func(reassemble.Store) error) error {
	return s.Store.BatchScope(func(v reassemble.Store) error {
		in := &lookStore{Store: v.(*fsstore.Store)}
		defer func() { s.n += in.n }()
		return fn(in)
	})
}

func (s *lookStore) LookupForPlan(hs []reassemble.Hash) (map[reassemble.Hash]int64, map[reassemble.Hash][]*reassemble.Recipe, error) {
	s.n += len(hs)
	return s.Store.LookupForPlan(hs)
}

// TestKeptBuilds: what an object is built from is read once for all sessions, and again only
// where it changed; and a blob whose file is lost, which the store does not know, is not taken
// as there.
func TestKeptBuilds(t *testing.T) {
	st, err := fsstore.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	looks := &lookStore{Store: st}
	reg := reassemble.NewRegistry()
	if err := reg.RegisterOp(flipAtOp{}); err != nil {
		t.Fatal(err)
	}
	a := newArchive(t, looks, reg)
	of := func(b byte) []byte { return fill(b, 300<<10) }
	base, side := putBlob(t, st, of(1)), putBlob(t, st, of(2))
	from := func(b byte, ds ...reassemble.Digests) reassemble.Digests {
		var in []reassemble.InputSpec
		for _, d := range ds {
			in = append(in, reassemble.RefTo(d.ID, d.Size))
		}
		return reassemble.Digests{ID: putRecipe(t, st, flipAtOp{}.ID(), of(b), json.RawMessage(`{}`), in...), Size: 300 << 10}
	}
	mid := from(3, base)
	top := from(4, mid, side)
	trash := func(d reassemble.Digests) {
		if err := st.TrashBlob(d.ID, reassemble.ReasonGC); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name  string
		do    func()
		want  bool
		looks int
	}{
		{"first", func() {}, true, 4},
		{"again", func() {}, true, 0},
		{"another stored", func() { putBlob(t, st, of(5)) }, true, 0},
		{"a blob gone", func() { trash(base) }, false, 3},
		{"the blob back", func() { putBlob(t, st, of(1)) }, true, 3},
		{"what is between stored too", func() { putBlob(t, st, of(3)) }, true, 2},
		{"so the blob is not needed", func() { trash(base) }, true, 0},
		{"built from what it builds", func() { from(3, top); trash(mid) }, false, 3},
		{"the blob back once more", func() { putBlob(t, st, of(1)) }, true, 3},
		{"a file lost", func() {
			if err := st.BlobFiles(func(h reassemble.Hash, p string, _ bool) error {
				if h != side.ID {
					return nil
				}
				return os.Remove(p)
			}); err != nil {
				t.Fatal(err)
			}
		}, false, 0},
		{"still lost", func() {}, false, 2},
		{"stored again", func() { putBlob(t, st, of(2)) }, true, 2},
	} {
		tt.do()
		looks.n = 0
		if got, err := a.KeptBuilds(t.Context(), top.ID); err != nil || got != tt.want {
			t.Errorf("%s: %v (%v), want %v", tt.name, got, err, tt.want)
		}
		if looks.n != tt.looks {
			t.Errorf("%s: %d looked up, want %d", tt.name, looks.n, tt.looks)
		}
	}

	// An object just stored, which nothing kept can tell of: what it is made of is not looked under.
	defer reassemble.CountAtOnce()()
	var counted []string
	b := newArchive(t, looks, reg, reassemble.WithObserver(func(ev reassemble.Event) {
		if e, ok := ev.(reassemble.TaskEnded); ok && e.Status.Kind == "rebuildable" {
			counted = append(counted, fmt.Sprint(e.Status.Done, " ", e.Status.Unit))
		}
	}))
	if at := b.CheckedAt(); !at.IsZero() {
		t.Errorf("checked at %v before any check", at)
	}
	for _, tt := range []struct {
		name    string
		b       byte
		on      reassemble.Digests
		want    bool
		looks   int
		counted string
	}{
		// Itself, among what is committed and in the batch; and what that stands on.
		{"nothing kept yet", 6, top, true, 6, "4 recipes"},
		{"kept", 7, top, true, 2, "1 recipes"},
		{"on what is not stored", 8, reassemble.Digests{ID: reassemble.Hash{9}, Size: 300 << 10}, false, 4, "1 recipes"},
	} {
		looks.n, counted = 0, nil
		start := time.Now()
		got, err := b.SessionBuilds(t.Context(), func(in reassemble.Store) reassemble.Hash {
			return putRecipe(t, in, flipAtOp{}.ID(), of(tt.b), json.RawMessage(`{}`), reassemble.RefTo(tt.on.ID, tt.on.Size))
		})
		if err != nil || got != tt.want {
			t.Errorf("%s: %v (%v), want %v", tt.name, got, err, tt.want)
		}
		if s := strings.Join(counted, ", "); looks.n != tt.looks || s != tt.counted {
			t.Errorf("%s: %d looked up, counted %q, want %d, %q", tt.name, looks.n, s, tt.looks, tt.counted)
		}
		if at := b.CheckedAt(); at.Before(start) || at.After(time.Now()) {
			t.Errorf("%s: checked at %v, want since %v", tt.name, at, start)
		}
	}
}

// TestCheckWaits: an ingest whose check waits for another's is said to, and no longer once it has made it.
func TestCheckWaits(t *testing.T) {
	st, err := fsstore.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	reg := reassemble.NewRegistry()
	if err := reg.RegisterOp(flipAtOp{}); err != nil {
		t.Fatal(err)
	}
	a := newArchive(t, st, reg)
	base := putBlob(t, st, fill(1, 300<<10))
	letGo := sync.OnceFunc(a.HoldKept())
	defer letGo()
	job := a.StartStages(t.Context(), "storing", "x", 300<<10)
	defer job.End(nil)
	done := make(chan error, 1)
	go func() {
		ok, err := a.SessionBuilds(job.In(0), func(in reassemble.Store) reassemble.Hash {
			return putRecipe(t, in, flipAtOp{}.ID(), fill(2, 300<<10), json.RawMessage(`{}`), reassemble.RefTo(base.ID, base.Size))
		})
		if err == nil && !ok {
			err = errors.New("does not build")
		}
		done <- err
	}()
	waits := func() bool { ops := a.Ops(); return len(ops) == 1 && ops[0].Elsewhere }
	until(t, waits)
	letGo()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if waits() {
		t.Error("said to wait once it has checked")
	}
}
