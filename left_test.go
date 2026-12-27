package reassemble_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// TestSweep puts a file of whole's under blobs/ that no row names, and sweeps: it goes only if
// whole builds without it, and nothing else does.
func TestSweep(t *testing.T) {
	ctx := context.Background()
	rest := unlike(1, 100<<10)
	whole := append([]byte("head"), rest...)
	sum := func(b []byte) reassemble.Hash { return reassemble.DefaultHash.Sum(b) }
	path := func(w *purgeWorld, name string) string { return filepath.Join(w.dir, "blobs", name[:2], name) }
	leave := func(w *purgeWorld, name string) {
		w.t.Helper()
		w.check(os.MkdirAll(filepath.Dir(path(w, name)), 0o755), os.WriteFile(path(w, name), whole, 0o444))
	}
	name := sum(whole).String()
	built := func(w *purgeWorld) reassemble.Hash { putBlob(w.t, w.st, rest); return w.of(whole, 4, rest) }
	for _, tt := range []struct {
		name          string
		do            func(w *purgeWorld)
		file          string
		counted, gone bool
	}{
		{"of a recipe", func(w *purgeWorld) { built(w) }, name, true, true},
		{"of a recipe, compressed", func(w *purgeWorld) { built(w) }, name + ".zst", true, true},
		{"beside its blob in the other form", func(w *purgeWorld) { putBlob(w.t, w.st, whole) }, name + ".zst", true, true},
		{"of no recipe", func(w *purgeWorld) {}, name, true, false},
		{"of a recipe whose input is not there", func(w *purgeWorld) { w.of(whole, 4, rest) }, name, true, false},
		{"of a recipe whose input's file is lost", func(w *purgeWorld) {
			built(w)
			w.check(os.Remove(path(w, sum(rest).String())))
		}, name, true, false},
		{"of a provisional recipe", func(w *purgeWorld) {
			id := built(w)
			w.check(w.st.AddNote("provisional", []string{name + " " + id.String()}))
		}, name, true, false},
		{"of a recipe in trash", func(w *purgeWorld) { w.check(w.st.TrashRecipe(sum(whole), built(w), "test")) }, name, true, false},
		{"its blob's own", func(w *purgeWorld) { putBlob(w.t, w.st, whole) }, "", false, false},
		{"of no blob's name", func(w *purgeWorld) { built(w) }, name + ".bak", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newPurgeWorld(t, false)
			tt.do(w)
			files := func() int {
				ps, err := filepath.Glob(filepath.Join(w.dir, "blobs", "*", "*"))
				w.check(err)
				return len(ps)
			}
			if tt.file != "" {
				leave(w, tt.file)
			}
			a := w.archive()
			st, err := a.Stats(ctx)
			if w.check(err); (st.Left == 1) != tt.counted || tt.counted && st.LeftBytes != 102404 {
				t.Errorf("stats: %d left, %d bytes", st.Left, st.LeftBytes)
			}
			before := files()
			for _, dry := range []bool{true, false} {
				rep, err := a.Sweep(ctx, reassemble.SweepOptions{DryRun: dry})
				w.check(err)
				if (rep.Files == 1) != tt.gone || (rep.Bytes == 102404) != tt.gone || (len(rep.Kept) == 1) != (tt.counted && !tt.gone) {
					t.Errorf("dry run %v: %+v", dry, rep)
				}
				want := before
				if tt.gone && !dry {
					want--
				}
				if n := files(); n != want {
					t.Errorf("dry run %v: %d files, want %d", dry, n, want)
				}
			}
			if tt.gone {
				if _, err := os.Stat(path(w, tt.file)); !os.IsNotExist(err) {
					t.Errorf("not the one that went: %v", err)
				}
				if _, err := a.Verify(ctx, sum(whole), false); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

// TestSweepAdopting sweeps while another process, its batch open, has renamed a blob's file
// into place and not committed its row.
func TestSweepAdopting(t *testing.T) {
	ctx := context.Background()
	w := newPurgeWorld(t, false)
	rest := unlike(1, 100<<10)
	whole := append([]byte("head"), rest...)
	putBlob(t, w.st, rest)
	w.of(whole, 4, rest)
	other, err := fsstore.Open(w.dir)
	w.check(err)
	defer other.Close()
	a := w.archive()
	type result struct {
		rep reassemble.SweepReport
		err error
	}
	done := make(chan result, 1)
	w.check(other.Batch(func() error {
		putBlob(t, other, whole)
		if st, err := a.Stats(ctx); err != nil || st.Left != 1 {
			t.Errorf("%d left, %v: the file is not in place", st.Left, err)
		}
		go func() { rep, err := a.Sweep(ctx, reassemble.SweepOptions{}); done <- result{rep, err} }()
		select {
		case r := <-done:
			t.Errorf("did not wait: %+v", r)
			done <- r
		case <-time.After(200 * time.Millisecond):
		}
		return nil
	}))
	if r := <-done; r.err != nil || r.rep.Files+len(r.rep.Kept) > 0 {
		t.Errorf("swept %+v, %v", r.rep, r.err)
	}
	b, err := other.OpenBlob(reassemble.DefaultHash.Sum(whole))
	w.check(err)
	b.Close()
}
