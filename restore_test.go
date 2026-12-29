package reassemble_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// world is a store with "Haaaaaaaa", of a blob of a's, which has a view, a cat of c's.
type world struct {
	t              *testing.T
	st             reassemble.Store
	a              *reassemble.Archive
	root, in       reassemble.Hash
	view, viewIn   reassemble.Hash
	rootID, viewID reassemble.Hash // their recipes
}

func (w *world) check(errs ...error) {
	w.t.Helper()
	if err := errors.Join(errs...); err != nil {
		w.t.Fatal(err)
	}
}

func newWorld(t *testing.T, st reassemble.Store) *world {
	w := &world{t: t, st: st}
	a, c := putBlob(t, st, []byte("aaaaaaaa")), putBlob(t, st, []byte("cccc"))
	root := catRecipe(t, st, []byte("Haaaaaaaa"), reassemble.InputSpec{Data: []byte("H")}, reassemble.RefTo(a.ID, a.Size))
	view := catRecipe(t, st, []byte("Ucccc"), reassemble.InputSpec{Data: []byte("U")}, reassemble.RefTo(c.ID, c.Size))
	w.root, w.in, w.view, w.viewIn = root.Target.ID, a.ID, view.Target.ID, c.ID
	var err error
	w.rootID, err = st.PutRecipe(root)
	w.check(err)
	w.viewID, err = st.PutRecipe(view)
	w.check(err, st.AddView(reassemble.View{Of: w.root, ID: w.view, Name: "v", By: "x@1"}), st.AddPath("p", w.root), st.SetRef("r", w.root))
	w.open()
	return w
}

func (w *world) open() {
	reg := reassemble.NewRegistry()
	w.check(reg.RegisterOp(catOp{}))
	w.a = reassemble.New(w.st, reg)
	w.t.Cleanup(func() { w.a.Close() })
}

// unref deletes the ref and collects all of it.
func (w *world) unref() {
	w.t.Helper()
	w.check(w.st.DeleteRef("r"), w.st.SetRetention(0))
	rep, err := w.a.GC(context.Background(), reassemble.GCOptions{})
	w.check(err)
	if rep.Swept != 4 {
		w.t.Fatalf("swept %+v", rep)
	}
}

func (w *world) name(h reassemble.Hash) string {
	return map[reassemble.Hash]string{w.root: "root", w.in: "in", w.view: "view", w.viewIn: "viewIn"}[h]
}

func TestRestore(t *testing.T) {
	ctx := context.Background()
	object := func(h func(w *world) reassemble.Hash) func(w *world) (reassemble.RestoreReport, error) {
		return func(w *world) (reassemble.RestoreReport, error) {
			return w.a.Restore(ctx, []reassemble.Hash{h(w)})
		}
	}
	root := object(func(w *world) reassemble.Hash { return w.root })
	since := func(d time.Duration) func(w *world) (reassemble.RestoreReport, error) {
		return func(w *world) (reassemble.RestoreReport, error) { return w.a.RestoreSince(ctx, time.Now().Add(-d)) }
	}
	note := func(w *world) string { return w.root.String() + " " + w.rootID.String() }
	// provisional has root's bytes kept, and its recipe unproven, as another process left it.
	provisional := func(w *world) {
		putBlob(w.t, w.st, []byte("Haaaaaaaa"))
		w.check(w.st.AddNote("provisional", []string{note(w)}))
		w.open()
	}
	tests := []struct {
		name   string
		delete func(w *world)
		undo   func(w *world) (reassemble.RestoreReport, error)
		// blobs recipes, then what is damaged, left, lost and unreached
		want    string
		missing []string // of the four, those not there after
		note    bool     // the recipe is provisional after
	}{
		{"nothing", func(*world) {}, root, "0 0 [] [] [] []", nil, false},
		{"unknown", func(*world) {}, object(func(*world) reassemble.Hash { return reassemble.Hash{9} }), "0 0 [] [] [?] []", nil, false},
		{"all a ref reached", (*world).unref, root, "2 2 [] [] [] [root]", nil, false},
		{"all since", (*world).unref, since(time.Hour), "2 2 [] [] [] [root]", nil, false},
		{"none since", (*world).unref, since(-time.Hour), "0 0 [] [] [] []", []string{"root", "in", "view", "viewIn"}, false},
		{"one of them", (*world).unref, object(func(w *world) reassemble.Hash { return w.view }), "1 1 [] [] [] [view]", []string{"root", "in"}, false},
		{"twice", (*world).unref, func(w *world) (reassemble.RestoreReport, error) {
			if _, err := root(w); err != nil {
				return reassemble.RestoreReport{}, err
			}
			return root(w)
		}, "0 0 [] [] [] []", nil, false},
		{"an input of what is stored", func(w *world) { w.check(w.st.TrashBlob(w.in, "test")) }, root, "1 0 [] [] [] []", nil, false},
		// Only what does not build without: view's bytes were not needed.
		{"an input that builds without", func(w *world) {
			putBlob(w.t, w.st, []byte("Ucccc"))
			w.check(w.st.TrashBlob(w.view, "decomposed"), w.st.TrashRecipe(w.root, w.rootID, "test"))
		}, root, "0 1 [] [] [] []", nil, false},
		{"disproven, by name", func(w *world) {
			provisional(w)
			w.check(w.st.TrashRecipe(w.root, w.rootID, reassemble.ReasonDisproven), w.st.DeleteNote("provisional", note(w)))
			w.open()
		}, root, "0 1 [] [] [] []", nil, true},
		{"disproven, since", func(w *world) {
			provisional(w)
			w.check(w.st.TrashRecipe(w.root, w.rootID, reassemble.ReasonDisproven), w.st.DeleteNote("provisional", note(w)))
			w.open()
		}, since(time.Hour), "0 0 [] [root] [] []", nil, false},
		// Collected before it was proven, and its note then dropped.
		{"unproven", func(w *world) {
			provisional(w)
			w.unref()
			w.check(w.st.DeleteNote("provisional", note(w)))
			w.open()
		}, root, "3 2 [] [] [] [root]", nil, true},
		{"unproven, its bytes lost", func(w *world) {
			w.check(w.st.AddNote("provisional", []string{note(w)}))
			w.open()
			w.unref()
			w.check(w.st.DeleteNote("provisional", note(w)))
			w.open()
		}, root, "1 1 [] [root] [root] [view]", nil, false},
	}
	for _, tt := range tests {
		for _, kind := range []string{"mem", "fs"} {
			t.Run(tt.name+"/"+kind, func(t *testing.T) {
				var st reassemble.Store = memstore.New()
				if kind == "fs" {
					fs, err := fsstore.Init(t.TempDir())
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { fs.Close() })
					st = fs
				}
				w := newWorld(t, st)
				tt.delete(w)
				rep, err := tt.undo(w)
				w.check(err)
				if got := w.report(rep); got != tt.want {
					t.Errorf("restored %s, want %s", got, tt.want)
				}
				notes, err := st.Note("provisional")
				w.check(err)
				if (len(notes) > 0) != tt.note {
					t.Errorf("provisional: %v, want %v", notes, tt.note)
				}
				if len(rep.Lost) > 0 {
					return
				}
				for h, want := range map[reassemble.Hash]string{w.root: "Haaaaaaaa", w.in: "aaaaaaaa", w.view: "Ucccc", w.viewIn: "cccc"} {
					var got bytes.Buffer
					err := w.a.Build(ctx, h, &got)
					if gone := slices.Contains(tt.missing, w.name(h)); gone != errors.Is(err, reassemble.ErrNotFound) || !gone && got.String() != want {
						t.Errorf("%s: %q, %v", w.name(h), got.String(), err)
					}
				}
				if len(tt.missing) == 0 {
					vs, err := st.Views(w.root)
					ps, err2 := st.Paths("p")
					if err := errors.Join(err, err2); err != nil || len(vs) != 1 || vs[0] != (reassemble.View{Of: w.root, ID: w.view, Name: "v", By: "x@1"}) || !slices.Equal(ps, []reassemble.Hash{w.root}) {
						t.Errorf("views %v, paths %v, %v", vs, ps, err)
					}
				}
			})
		}
	}
}

func (w *world) report(rep reassemble.RestoreReport) string {
	names := func(hs []reassemble.Hash) []string {
		out := []string{}
		for _, h := range hs {
			n := w.name(h)
			if n == "" {
				n = "?"
			}
			out = append(out, n)
		}
		return out
	}
	of := func(ts []reassemble.Trashed) []string {
		var hs []reassemble.Hash
		for _, t := range ts {
			hs = append(hs, t.Object)
		}
		return names(hs)
	}
	return fmt.Sprint(rep.Blobs, rep.Recipes, of(rep.Damaged), of(rep.Left), names(rep.Lost), names(rep.Unreached))
}

// TestRestoreMissing puts an older store.db back over a store whose files have moved to
// trash since, or been damaged there.
func TestRestoreMissing(t *testing.T) {
	ctx := context.Background()
	x, y := bytes.Repeat([]byte("x"), 1), make([]byte, 100<<10)
	for i := range y { // not to be compressed
		y[i] = byte(i * i >> 7 * 31)
	}
	y = append(y, x...)
	for _, tt := range []struct {
		name   string
		copies int // deletions of y since
		damage int // of them, the latest so many
		found  int
		want   string
	}{
		{"one copy", 1, 0, 1, "1 0 [] [] [] []"},
		{"two", 2, 0, 2, "1 0 [] [] [] []"},
		{"two, the later damaged", 2, 1, 2, "1 0 [?] [] [] []"},
		{"both damaged", 2, 2, 2, "0 0 [? ?] [] [?] []"},
		{"none deleted", 0, 0, 0, "0 0 [] [] [] []"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			open := func() *fsstore.Store {
				st, err := fsstore.Open(dir)
				if err != nil {
					t.Fatal(err)
				}
				return st
			}
			st, err := fsstore.Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			h := putBlob(t, st, y).ID
			w := &world{t: t}
			w.check(st.SetRef("y", h), st.Close())
			db, err := os.ReadFile(filepath.Join(dir, "store.db"))
			w.check(err)
			st = open()
			for i := range tt.copies {
				if i > 0 {
					putBlob(t, st, y)
				}
				w.check(st.TrashBlob(h, "test"))
				// The store's own reads on opening can hold the move back; stored again before
				// it, y would share a file with its copy in trash.
				for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
					_, err := st.FindTrash(ctx)
					w.check(err)
					moved, err := filepath.Glob(filepath.Join(dir, "trash", "*", "*"))
					w.check(err)
					if len(moved) == i+1 {
						break
					} else if time.Now().After(end) {
						t.Fatalf("files in trash after %d deletions: %v", i+1, moved)
					}
				}
			}
			w.check(st.Close())
			copies, err := filepath.Glob(filepath.Join(dir, "trash", "*", "*"))
			w.check(err)
			slices.Sort(copies) // by when, after the hash
			for _, p := range copies[len(copies)-tt.damage:] {
				w.check(os.Chmod(p, 0o644), os.WriteFile(p, []byte("not y"), 0o644))
			}
			for _, s := range []string{"-wal", "-shm"} {
				w.check(os.RemoveAll(filepath.Join(dir, "store.db"+s)))
			}
			w.check(os.WriteFile(filepath.Join(dir, "store.db"), db, 0o644))

			w.st = open()
			defer func() { w.st.(*fsstore.Store).Close() }()
			w.open()
			rep, err := w.a.RestoreMissing(ctx)
			w.check(err)
			if got := w.report(rep); got != tt.want || rep.Found != tt.found {
				t.Errorf("restored %s, %d found; want %s, %d", got, rep.Found, tt.want, tt.found)
			}
			var got bytes.Buffer
			if err := w.a.Build(ctx, h, &got); (err == nil) != (len(rep.Lost) == 0) || err == nil && !bytes.Equal(got.Bytes(), y) {
				t.Errorf("build: %v", err)
			}
		})
	}
}
