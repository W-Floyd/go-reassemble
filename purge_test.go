package reassemble_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// cutOp is the end of its input, which catOp builds from that and what it left out.
type cutOp struct{ catOp }

func (cutOp) ID() reassemble.OpID                         { return reassemble.OpID{Name: "cut", Version: 1} }
func (cutOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (cutOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	rc, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	if _, err := io.CopyN(io.Discard, rc, inputs[0].Size()-size); err != nil {
		return err
	}
	_, err = io.Copy(w, rc)
	return err
}

// lateOp is catOp, calling during once it has read its inputs.
type lateOp struct {
	catOp
	during func()
}

func (lateOp) ID() reassemble.OpID { return reassemble.OpID{Name: "late", Version: 1} }
func (o lateOp) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	err := o.catOp.Build(ctx, env, params, inputs, size, w)
	o.during()
	return err
}

// purgeWorld is newWorld on a store on disk, unless fs is nil, with what purges need.
type purgeWorld struct {
	older *time.Duration // PurgeOptions.Older
	*world
	dir string
	fs  *fsstore.Store
	// observe is called as a task of a purge ends, by name.
	observe func(name string)
	// during is called the first time lateOp builds in one.
	during func()
}

func newPurgeWorld(t *testing.T, mem bool) *purgeWorld {
	dir := t.TempDir()
	if mem {
		return &purgeWorld{world: newWorld(t, memstore.New()), dir: dir}
	}
	st, err := fsstore.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &purgeWorld{world: newWorld(t, st), dir: dir, fs: st}
}

func (w *purgeWorld) archive() *reassemble.Archive {
	reg := reassemble.NewRegistry()
	w.check(reg.RegisterOp(catOp{}), reg.RegisterOp(cutOp{}), reg.RegisterOp(lateOp{during: func() {
		if f := w.during; f != nil {
			w.during = nil
			f()
		}
	}}))
	a := reassemble.New(w.st, reg, reassemble.WithObserver(func(e reassemble.Event) {
		if te, ok := e.(reassemble.TaskEnded); ok && te.Status.Kind == "purge" && w.observe != nil {
			w.observe(te.Status.Name)
		}
	}))
	w.t.Cleanup(func() { a.Close() })
	return a
}

// expire puts what is in trash past the retention.
func (w *world) expire() { w.t.Helper(); w.check(w.st.SetRetention(0)) }

// age puts what is in trash and the ref log now, and nothing after, past the retention.
func (w *purgeWorld) age() {
	w.t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(w.dir, "store.db"))
	w.check(err)
	defer db.Close()
	keep, err := w.st.Retention()
	w.check(err)
	for _, t := range []string{"trash", "ref_log"} {
		_, err = db.Exec(`UPDATE `+t+` SET aged = aged - ?`, int64(keep))
		w.check(err)
	}
}

// moved is whether the files of all deleted are in trash.
func (w *purgeWorld) moved() bool {
	w.t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(w.dir, "store.db"))
	w.check(err)
	defer db.Close()
	n := 0
	w.check(db.QueryRow(`SELECT count(*) FROM trash WHERE moved = 0`).Scan(&n))
	return n == 0
}

// large stores b, a blob with a file, as the ref name.
func (w *world) large(name string, b []byte) reassemble.Hash {
	w.t.Helper()
	h := putBlob(w.t, w.st, b).ID
	w.check(w.st.SetRef(name, h))
	return h
}

// unlike is bytes that do not compress.
func unlike(seed byte, n int) []byte {
	b := make([]byte, n)
	x := uint32(seed) + 1
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = byte(x)
	}
	return b
}

// of is a recipe that builds whole from a head and the object rest.
func (w *world) of(whole []byte, head int, rest []byte) reassemble.Hash {
	w.t.Helper()
	r := catRecipe(w.t, w.st, whole, reassemble.InputSpec{Data: whole[:head]}, reassemble.RefTo(w.st.Identity().Sum(rest), int64(len(rest))))
	id, err := w.st.PutRecipe(r)
	w.check(err)
	return id
}

func TestPurge(t *testing.T) {
	ctx := context.Background()
	rest := unlike(1, 100<<10)
	whole := append([]byte("head"), rest...)
	sum := func(b []byte) reassemble.Hash { return reassemble.DefaultHash.Sum(b) }
	flip := func(w *purgeWorld, h reassemble.Hash) {
		w.t.Helper()
		p, _, err := w.fs.BlobFile(h)
		w.check(err)
		b, err := os.ReadFile(p)
		w.check(err)
		b[len(b)/2] ^= 1
		w.check(os.Chmod(p, 0o644), os.WriteFile(p, b, 0o644))
	}
	// decomposed is whole, its bytes in trash, built from rest.
	decomposed := func(w *purgeWorld) {
		w.large("whole", whole)
		putBlob(w.t, w.st, rest)
		w.of(whole, 4, rest)
		w.check(w.st.TrashBlob(sum(whole), reassemble.ReasonDecomposed))
	}
	late := func(w *purgeWorld) {
		w.large("whole", whole)
		putBlob(w.t, w.st, rest)
		r := catRecipe(w.t, w.st, whole, reassemble.InputSpec{Data: whole[:4]}, reassemble.RefTo(sum(rest), int64(len(rest))))
		r.Op = "late@1"
		_, err := w.st.PutRecipe(r)
		w.check(err, w.st.TrashBlob(sum(whole), "test"))
		w.expire()
	}
	hour := time.Hour
	root := reassemble.Hash{1} // stands for w.root
	tests := []struct {
		name string
		do   func(w *purgeWorld)
		dry  bool
		// proven, blobs, recipes, refs, waiting, then the refs of what failed
		want    string
		trash   int // entries left
		files   int // under trash/
		restore reassemble.Hash
	}{
		{"what it was built from deleted meanwhile", func(w *purgeWorld) {
			late(w)
			w.during = func() { w.check(w.st.TrashBlob(sum(rest), "test")) }
		}, false, "0 0 0 0 0 [whole]", 2, 2, sum(whole)},
		{"what it was built from replaced meanwhile", func(w *purgeWorld) {
			late(w)
			w.during = func() {
				w.check(w.st.TrashBlob(sum(rest), "test"))
				putBlob(w.t, w.st, rest) // its own deletion is for the next purge
			}
		}, false, "1 1 0 0 1 []", 1, 1, reassemble.Hash{}},
		{"what it was built from damaged meanwhile", func(w *purgeWorld) {
			late(w)
			w.during = func() { flip(w, sum(rest)) }
		}, false, "0 0 0 0 0 [whole]", 1, 1, sum(whole)},
		{"what builds it deleted once the index was checked", func(w *purgeWorld) {
			decomposed(w)
			w.expire()
			w.observe = func(name string) {
				if name == "checking the index" {
					w.check(w.st.TrashBlob(sum(rest), "test"))
				}
			}
		}, false, "0 0 0 0 0 [whole]", 2, 2, sum(whole)},
		{"nothing", func(w *purgeWorld) {}, false, "0 0 0 0 0 []", 0, 0, reassemble.Hash{}},
		{"within the retention", decomposed, false, "0 0 0 0 0 []", 1, 1, reassemble.Hash{}},
		{"within the retention, all asked for", func(w *purgeWorld) { decomposed(w); w.older = new(time.Duration) }, false, "1 1 0 0 0 []", 0, 0, reassemble.Hash{}},
		{"within the retention, all asked for, dry run", func(w *purgeWorld) { decomposed(w); w.older = new(time.Duration) }, true, "1 1 0 0 0 []", 1, 1, reassemble.Hash{}},
		{"within the retention, older asked for", func(w *purgeWorld) { decomposed(w); w.older = &hour }, false, "0 0 0 0 0 []", 1, 1, reassemble.Hash{}},
		{"past the retention, older asked for", func(w *purgeWorld) { decomposed(w); w.expire(); w.older = &hour }, false, "0 0 0 0 0 []", 1, 1, reassemble.Hash{}},
		{"all asked for, a byte flipped in what builds it", func(w *purgeWorld) {
			decomposed(w)
			flip(w, sum(rest))
			w.older = new(time.Duration)
		}, false, "0 0 0 0 0 [whole]", 1, 1, sum(whole)},
		// Its ref can be brought back yet: it goes only as what a ref reaches does.
		{"all asked for, its ref just deleted", func(w *purgeWorld) {
			decomposed(w)
			w.check(w.st.DeleteRef("whole"))
			w.older = new(time.Duration)
		}, false, "1 1 0 0 0 []", 0, 0, reassemble.Hash{}},
		{"all asked for, its ref just deleted, collected", func(w *purgeWorld) {
			w.large("whole", whole)
			w.check(w.st.DeleteRef("whole"), w.st.TrashBlob(sum(whole), "test"))
			w.older = new(time.Duration)
		}, false, "0 1 0 1 0 []", 0, 0, reassemble.Hash{}},
		{"all asked for, its ref just deleted, collected, dry run", func(w *purgeWorld) {
			w.large("whole", whole)
			w.check(w.st.DeleteRef("whole"), w.st.TrashBlob(sum(whole), "test"))
			w.older = new(time.Duration)
		}, true, "0 1 0 0 0 []", 1, 1, sum(whole)},
		{"its ref just deleted, collected", func(w *purgeWorld) {
			w.large("whole", whole)
			w.check(w.st.DeleteRef("whole"), w.st.TrashBlob(sum(whole), "test"))
		}, false, "0 0 0 0 0 []", 1, 1, sum(whole)},
		{"older asked for, its ref just deleted, collected", func(w *purgeWorld) {
			w.large("whole", whole)
			w.check(w.st.DeleteRef("whole"), w.st.TrashBlob(sum(whole), "test"))
			w.older = &hour
		}, false, "0 0 0 0 0 []", 1, 1, sum(whole)},
		// Trash past the retention, and the ref deleted since: it goes only when that is past it too.
		{"collected, its ref deleted since", func(w *purgeWorld) {
			w.large("whole", whole)
			w.check(w.st.TrashBlob(sum(whole), "test"))
			w.age()
			w.check(w.st.DeleteRef("whole"))
		}, false, "0 0 0 0 1 []", 1, 1, sum(whole)},
		// Nothing goes, not even what is found unneeded.
		{"decomposed, and another deleted", func(w *purgeWorld) {
			decomposed(w)
			w.large("other", unlike(2, 100<<10))
			w.check(w.st.TrashBlob(sum(unlike(2, 100<<10)), "test"))
			w.expire()
		}, false, "0 0 0 0 0 [other]", 2, 2, sum(unlike(2, 100<<10))},
		// What whole lacks is in trash, though nothing of whole's own is.
		{"what builds it deleted", func(w *purgeWorld) {
			decomposed(w)
			w.expire()
			_, err := w.archive().Purge(ctx, reassemble.PurgeOptions{})
			w.check(err, w.st.TrashBlob(sum(rest), "test"))
		}, false, "0 0 0 0 0 [whole]", 1, 1, sum(whole)},
		// Nothing in trash would mend whole: that is for verify to say.
		{"all asked for, its ref just deleted, and its file lost", func(w *purgeWorld) {
			w.large("whole", whole)
			p, _, err := w.fs.BlobFile(sum(whole))
			w.check(err, w.st.DeleteRef("whole"), os.Remove(p))
			putBlob(w.t, w.st, rest)
			w.check(w.st.TrashBlob(sum(rest), "test"))
			w.older = new(time.Duration)
		}, false, "0 1 0 0 0 []", 0, 0, reassemble.Hash{}},
		{"decomposed", func(w *purgeWorld) { decomposed(w); w.expire() }, false, "1 1 0 0 0 []", 0, 0, reassemble.Hash{}},
		{"decomposed, dry run", func(w *purgeWorld) { decomposed(w); w.expire() }, true, "1 1 0 0 0 []", 1, 1, reassemble.Hash{}},
		{"stored again", func(w *purgeWorld) {
			w.large("whole", whole)
			w.check(w.st.TrashBlob(sum(whole), "test"))
			putBlob(w.t, w.st, whole)
			w.expire()
		}, false, "1 1 0 0 0 []", 0, 0, reassemble.Hash{}},
		// Not caught by the index, but by the rebuild.
		{"a byte flipped in what builds it", func(w *purgeWorld) { decomposed(w); flip(w, sum(rest)); w.expire() }, false, "0 0 0 0 0 [whole]", 1, 1, sum(whole)},
		{"what builds it lost", func(w *purgeWorld) {
			decomposed(w)
			p, _, err := w.fs.BlobFile(sum(rest))
			w.check(err, os.Remove(p))
			w.expire()
		}, false, "0 0 0 0 0 [whole]", 1, 1, sum(whole)},
		// Read, and so decoded and cached, before it was damaged.
		{"a byte flipped since it was read", func(w *purgeWorld) {
			zeros := make([]byte, 200<<10)
			body := append([]byte("head"), zeros...)
			w.large("whole", body)
			putBlob(w.t, w.st, zeros)
			w.of(body, 4, zeros)
			w.check(w.st.TrashBlob(sum(body), "test"))
			_, err := w.a.Verify(ctx, sum(body), false)
			w.check(err)
			p, z, err := w.fs.BlobFile(sum(zeros))
			w.check(err)
			if !z {
				w.t.Fatal("not compressed")
			}
			b, err := os.ReadFile(p)
			w.check(err)
			b[20] ^= 0xff
			w.check(os.Chmod(p, 0o644), os.WriteFile(p, b, 0o644))
			w.expire()
		}, false, "0 0 0 0 0 [whole]", 1, 1, reassemble.DefaultHash.Sum(append([]byte("head"), make([]byte, 200<<10)...))},
		{"its recipe unproven", func(w *purgeWorld) {
			w.large("whole", whole)
			putBlob(w.t, w.st, rest)
			id := w.of(whole, 4, rest)
			w.check(w.st.AddNote("provisional", []string{sum(whole).String() + " " + id.String()}), w.st.TrashBlob(sum(whole), "test"))
			w.expire()
		}, false, "0 0 0 0 0 [whole]", 1, 1, reassemble.Hash{}},
		// Each could be built from the other, had either its bytes.
		{"two deleted, each of the other", func(w *purgeWorld) {
			ab, ba := []byte("abab"), []byte("bab")
			w.large("ab", ab)
			w.large("ba", ba)
			w.of(ab, 1, ba)
			r := catRecipe(w.t, w.st, ba, reassemble.RefTo(sum(ab), 4))
			r.Op, r.Target.Size = "cut@1", 3
			_, err := w.st.PutRecipe(r)
			w.check(err, w.st.TrashBlob(sum(ab), "test"), w.st.TrashBlob(sum(ba), "test"))
			w.expire()
		}, false, "0 0 0 0 0 [ab ba ab ba]", 2, 0, sum([]byte("abab"))},
		{"unreached", func(w *purgeWorld) { w.unref(); w.expire() }, false, "0 2 2 1 0 []", 0, 0, reassemble.Hash{}},
		{"unreached, dry run", func(w *purgeWorld) { w.unref(); w.expire() }, true, "0 2 2 0 0 []", 6, 0, root},
		// What a deleted recipe takes, that could still be restored, stays with it.
		{"what a recipe in trash takes", func(w *purgeWorld) {
			w.large("whole", whole)
			putBlob(w.t, w.st, rest)
			id := w.of(whole, 4, rest)
			w.check(w.st.TrashBlob(sum(rest), "test"))
			w.age()
			w.check(w.st.TrashRecipe(sum(whole), id, "pruned"))
		}, false, "0 0 0 0 1 []", 2, 1, sum(whole)},
		{"and once that is expired too", func(w *purgeWorld) {
			w.large("whole", whole)
			putBlob(w.t, w.st, rest)
			id := w.of(whole, 4, rest)
			w.check(w.st.TrashBlob(sum(rest), "test"), w.st.TrashRecipe(sum(whole), id, "pruned"))
			w.age()
		}, false, "1 1 1 0 0 []", 0, 0, reassemble.Hash{}},
		// An object with something still to restore keeps all it had.
		{"unreached, in part expired", func(w *purgeWorld) {
			w.unref()
			w.check(w.st.SetRetention(reassemble.DefaultRetention))
			w.age()
			putBlob(w.t, w.st, []byte("aaaaaaaa"))
			w.check(w.st.TrashBlob(w.in, "test"))
		}, false, "0 1 2 1 1 []", 2, 0, reassemble.Hash{}},
		{"pinned", func(w *purgeWorld) {
			w.unref()
			w.expire()
			w.check(w.st.Pin("other", []reassemble.Hash{w.root}, time.Now().Add(time.Hour)))
		}, false, "0 0 0 0 6 []", 6, 0, root},
	}
	run := func(t *testing.T, i int, mem, rebuild bool) {
		tt := tests[i]
		w := newPurgeWorld(t, mem)
		// A reader of the store's own can hold back the checkpoint a deleted file waits for.
		for tt.do(w); !mem && !w.moved(); tt.do(w) {
			w = newPurgeWorld(t, mem)
		}
		a := w.archive()
		rep, err := a.Purge(ctx, reassemble.PurgeOptions{DryRun: tt.dry, Older: w.older, Rebuild: rebuild})
		failed := []string{}
		for _, f := range rep.Failed {
			for _, name := range f.Refs {
				name, _, _ = strings.Cut(name, " before ") // when a ref no longer there was moved
				failed = append(failed, name)
			}
		}
		if got := fmt.Sprint(rep.Proven, rep.Blobs, rep.Recipes, rep.Refs, rep.Waiting, failed); got != tt.want || (err != nil) != (len(failed) > 0) {
			t.Errorf("purged %s, want %s: %v", got, tt.want, err)
		}
		n := 0
		w.check(w.st.Trash(ctx, func(reassemble.Trashed) error { n++; return nil }))
		var files []string
		w.check(filepath.WalkDir(w.dir, func(p string, e fs.DirEntry, err error) error {
			if err == nil && !e.IsDir() && strings.Contains(p, "/trash/") {
				files = append(files, p)
			}
			return err
		}))
		if n != tt.trash || !mem && len(files) != tt.files {
			t.Errorf("left in trash: %d, files %v; want %d and %d", n, files, tt.trash, tt.files)
		}
		if tt.restore != (reassemble.Hash{}) {
			h := tt.restore
			if h == root {
				h = w.root
			}
			back, err := a.Restore(ctx, []reassemble.Hash{h})
			w.check(err)
			if _, err := a.Verify(ctx, h, false); err != nil {
				t.Errorf("restored %s: %v", w.report(back), err)
			}
		}
		if !tt.dry && err == nil {
			for _, older := range []*time.Duration{w.older, nil} { // nothing it did stops the next
				if _, err := a.Purge(ctx, reassemble.PurgeOptions{Older: older, Rebuild: rebuild}); err != nil {
					t.Errorf("purged again: %v", err)
				}
			}
			refs, err := w.st.Refs()
			w.check(err)
			for _, h := range refs {
				if _, err := a.Verify(ctx, h, false); err != nil {
					t.Error(err)
				}
			}
		}
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { run(t, i, false, true) })
		// Damage only a rebuild sees, or made while one goes on.
		if !strings.Contains(tt.name, "flipped") && !strings.HasPrefix(tt.name, "what it was built from ") {
			t.Run(tt.name+", by the index", func(t *testing.T) { run(t, i, false, false) })
		}
		switch tt.name {
		case "nothing", "within the retention, all asked for", "past the retention, older asked for", "decomposed", "decomposed, dry run", "within the retention", "its recipe unproven", "unreached", "unreached, dry run", "pinned", "two deleted, each of the other":
			t.Run(tt.name+", in memory", func(t *testing.T) { run(t, i, true, true) })
			t.Run(tt.name+", in memory, by the index", func(t *testing.T) { run(t, i, true, false) })
		}
	}
}

// TestPurgeCancelled cancels a purge once the index is checked: nothing is destroyed, and the
// next does it all.
func TestPurgeCancelled(t *testing.T) {
	w := newPurgeWorld(t, false)
	w.check(w.st.TrashBlob(w.in, "test"))
	putBlob(t, w.st, []byte("aaaaaaaa"))
	w.expire()
	a := w.archive()
	ctx, cancel := context.WithCancel(context.Background())
	w.observe = func(name string) {
		if name == "checking the index" {
			cancel()
		}
	}
	if rep, err := a.Purge(ctx, reassemble.PurgeOptions{}); !errors.Is(err, context.Canceled) || rep.Blobs != 0 || len(rep.Failed) > 0 {
		t.Errorf("cancelled: %+v, %v", rep, err)
	}
	if rep, err := a.Purge(context.Background(), reassemble.PurgeOptions{}); err != nil || rep.Blobs != 1 {
		t.Errorf("again: %+v, %v", rep, err)
	}
}

// TestOnlyPurgeDestroys reads the source: what is stored is destroyed only by those listed.
func TestOnlyPurgeDestroys(t *testing.T) {
	rows := regexp.MustCompile(`DELETE FROM (blobs|recipes|trash|ref_log|clock)\b|DELETE FROM ` + "`")
	want := []string{
		// Whoever takes a permit.
		"left.go Sweep: Grant",
		"purge.go destroyPart: Grant",
		"purge.go destroyProven: Grant",
		"purge.go purgeBuilt: Grant",
		"purge.go purgeObject: Grant",
		"purge.go purgeReached: Grant",
		"purge.go purgeUnreached: Grant",
		"purge.go Purge: Grant",
		"purge.go forgetRefs: Grant",
		// Whoever calls the two of those that others may.
		"buildable.go free: destroyProven",
		"joins.go freeParts: destroyPart",
		// Rows: to trash, back from it, or by a permit.
		"store/fsstore/fsstore.go Forget: DELETE FROM `",
		"store/fsstore/purge.go DestroyRefLog: DELETE FROM ref_log",
		"store/fsstore/purge.go DestroyTrash: DELETE FROM trash",
		"store/fsstore/restore.go untrash: DELETE FROM trash",
		"store/fsstore/trash.go replaceRow: DELETE FROM blobs",
		"store/fsstore/trash.go takeBlobRow: DELETE FROM blobs",
		"store/fsstore/trash.go trashRecipeRow: DELETE FROM recipes",
		// Files: scratch, journals, and destroyFile, and who calls it.
		"store/fsstore/blobtemp.go Discard: Remove",
		"store/fsstore/blobtemp.go adoptBlobTemp: Remove",
		"store/fsstore/blobtemp.go unpack: Remove",
		"store/fsstore/copies.go DropCopy: Remove", // which no object rests on
		"store/fsstore/fsstore.go Close: RemoveAll",
		"store/fsstore/fsstore.go Discard: Remove",
		"store/fsstore/fsstore.go adoptRaw: Remove",
		"store/fsstore/fsstore.go maybeCompress: Remove",
		"store/fsstore/fsstore.go open: RemoveAll",
		"store/fsstore/journal.go Remove: Remove",
		"store/fsstore/journal.go removeStaleJournals: Remove",
		"store/fsstore/purge.go FlushTrash: destroyFile",
		"store/fsstore/tempfiles.go createTemp: Remove",
		"store/fsstore/tempfiles.go close: Remove",
		"store/fsstore/tempfiles.go removeDead: Remove",
		"store/fsstore/tempfiles.go removeDead: RemoveAll",
		"store/fsstore/tempfiles.go removeOrphans: Remove",
		"store/fsstore/trash.go copyFile: Remove",
		"store/fsstore/trash.go destroyFile: Remove",
		"store/fsstore/trash.go destroyRowless: destroyFile",
	}
	var got []string
	fset := token.NewFileSet()
	if err := filepath.WalkDir(".", func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			if n := e.Name(); p != "." && (n[0] == '.' || n[0] == '_' || n == "spike") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		p = filepath.ToSlash(p)
		for _, d := range f.Decls {
			in := "-"
			if fn, ok := d.(*ast.FuncDecl); ok {
				in = fn.Name.Name
			}
			ast.Inspect(d, func(n ast.Node) bool {
				what := ""
				switch n := n.(type) {
				case *ast.SelectorExpr:
					if s := n.Sel.Name; s == "destroyProven" || s == "destroyPart" {
						what = s
						break
					}
					x, _ := n.X.(*ast.Ident)
					if x == nil {
						break
					}
					switch s := x.Name + "." + n.Sel.Name; {
					case s == "purge.Grant":
						what = "Grant"
					case strings.HasPrefix(p, "store/fsstore/") && (s == "os.Remove" || s == "os.RemoveAll" || s == "os.Truncate"):
						what = n.Sel.Name
					}
				case *ast.CallExpr:
					if x, ok := n.Fun.(*ast.Ident); ok && x.Name == "destroyFile" {
						what = x.Name
					}
				case *ast.BasicLit:
					what = rows.FindString(n.Value)
				}
				if what != "" {
					got = append(got, p+" "+in+": "+what)
				}
				return true
			})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	slices.Sort(want)
	got = slices.Compact(got)
	for _, g := range got {
		if !slices.Contains(want, g) {
			t.Errorf("may destroy what is stored: %s", g)
		}
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("listed, and gone: %s", w)
		}
	}
}
