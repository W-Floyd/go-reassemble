package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// slowCat is catOp, slow by its estimate, counting its builds.
type slowCat struct {
	catOp
	builds *atomic.Int64
}

func (o slowCat) Build(ctx context.Context, env reassemble.Env, p json.RawMessage, in []reassemble.Input, size int64, w io.Writer) error {
	o.builds.Add(1)
	return o.catOp.Build(ctx, env, p, in, size, w)
}

type copyWorld struct {
	t      *testing.T
	dir    string
	st     *fsstore.Store
	a      *reassemble.Archive
	builds atomic.Int64
	now    time.Time
	opts   []reassemble.Option
}

func newCopyWorld(t *testing.T, opts ...reassemble.Option) *copyWorld {
	w := &copyWorld{t: t, dir: t.TempDir(), now: time.Now(), opts: opts}
	st, err := fsstore.Init(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	w.reopen()
	return w
}

func (w *copyWorld) check(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *copyWorld) reopen() {
	w.t.Helper()
	if w.a != nil {
		w.check(errors.Join(w.a.ReleasePins(), w.a.Close(), w.st.Close()))
	}
	st, err := fsstore.Open(w.dir)
	w.check(err)
	w.t.Cleanup(func() { st.Close() })
	reg := reassemble.NewRegistry()
	w.check(errors.Join(reg.RegisterOp(slowCat{builds: &w.builds}), reg.RegisterOp(splice.Op{}), reg.RegisterAnalyzer(pkgAna{version: 1, parts: 1}, 10)))
	w.st = st
	w.a = newArchive(w.t, st, reg, append([]reassemble.Option{reassemble.WithCopiesMinFree(0), reassemble.WithPinLinger(0),
		reassemble.WithClock(func() time.Time { return w.now })}, w.opts...)...)
}

// pkg ingests an object of size bytes that slowCat builds.
func (w *copyWorld) pkg(seed int64, size int) (reassemble.Hash, []byte) {
	w.t.Helper()
	b := make([]byte, size)
	rand.New(rand.NewSource(seed)).Read(b)
	copy(b, "PKG")
	d, err := w.a.Ingest(context.Background(), bytes.NewReader(b), reassemble.Hint{Path: "p"})
	w.check(err)
	w.check(w.st.SetRef("p"+string(rune('0'+seed)), d.ID))
	if _, err := w.st.BlobSize(d.ID); !errors.Is(err, reassemble.ErrNotFound) {
		w.t.Fatalf("its blob: %v, want ErrNotFound: a copy is none", err)
	}
	return d.ID, b
}

func (w *copyWorld) copies() map[reassemble.Hash]reassemble.Copy {
	w.t.Helper()
	cs, err := w.a.Copies()
	w.check(err)
	m := map[reassemble.Hash]reassemble.Copy{}
	for _, c := range cs {
		m[c.ID] = c
	}
	return m
}

func (w *copyWorld) has(h reassemble.Hash) bool {
	c, ok := w.copies()[h]
	return ok && !c.Missing
}

func (w *copyWorld) file(h reassemble.Hash) string {
	return filepath.Join(w.dir, "cache", h.String()[:2], h.String())
}

func (w *copyWorld) damage(h reassemble.Hash) {
	w.t.Helper()
	w.check(os.Chmod(w.file(h), 0o644))
	f, err := os.OpenFile(w.file(h), os.O_RDWR, 0)
	w.check(err)
	_, err = f.WriteAt([]byte("damaged"), 300_000)
	w.check(errors.Join(err, f.Close()))
}

func (w *copyWorld) read(h reassemble.Hash, how string) ([]byte, error) {
	ctx := context.Background()
	var rc io.ReadCloser
	var err error
	switch how {
	case "Build":
		var out bytes.Buffer
		err := w.a.Build(ctx, h, &out)
		return out.Bytes(), err
	case "Open":
		rc, _, err = w.a.Open(ctx, h)
	case "OpenRange":
		rc, err = w.a.OpenRange(ctx, h, 0, 1<<40)
	}
	w.check(err)
	defer rc.Close()
	return io.ReadAll(rc)
}

// TestCopyReads checks each way of reading an object slow to build, by what has become of its
// copy: what it reads, whether the op ran, and whether there is a copy after.
func TestCopyReads(t *testing.T) {
	const size = 700_000
	for _, tc := range []struct {
		name  string
		opts  []reassemble.Option
		spoil func(w *copyWorld, h reassemble.Hash)
		how   string
		fails bool // the first read, which had served damaged bytes before their hash was known
		built bool
		kept  bool
	}{
		{name: "copy", how: "Build", kept: true},
		{name: "copy", how: "Open", kept: true},
		{name: "copy", how: "OpenRange", kept: true},
		{name: "reopened", how: "Build", spoil: func(w *copyWorld, _ reassemble.Hash) { w.reopen() }, kept: true},
		{name: "none kept", opts: []reassemble.Option{reassemble.WithCopies(0)}, how: "Build", built: true},
		{name: "none wanted", opts: []reassemble.Option{reassemble.WithRetainer()}, how: "Open", built: true},
		{name: "gone", how: "Build", spoil: func(w *copyWorld, h reassemble.Hash) { w.check(os.Remove(w.file(h))) }, built: true},
		{name: "gone", how: "Open", spoil: func(w *copyWorld, h reassemble.Hash) { w.check(os.Remove(w.file(h))) }, built: true},
		{name: "gone", how: "OpenRange", spoil: func(w *copyWorld, h reassemble.Hash) { w.check(os.Remove(w.file(h))) }, built: true},
		{name: "cut short", how: "Open", spoil: func(w *copyWorld, h reassemble.Hash) {
			w.check(errors.Join(os.Chmod(w.file(h), 0o644), os.Truncate(w.file(h), 10)))
		}, built: true},
		{name: "damaged", how: "Build", spoil: (*copyWorld).damage, fails: true, built: true, kept: true},
		{name: "damaged", how: "Open", spoil: (*copyWorld).damage, fails: true, built: true, kept: true},
		{name: "damaged", how: "OpenRange", spoil: (*copyWorld).damage, built: true},
		{name: "let go", how: "Open", spoil: func(w *copyWorld, h reassemble.Hash) {
			w.check(os.RemoveAll(filepath.Join(w.dir, "cache")))
			w.reopen()
		}, built: true, kept: true},
	} {
		t.Run(tc.name+"/"+tc.how, func(t *testing.T) {
			w := newCopyWorld(t, tc.opts...)
			h, want := w.pkg(1, size)
			if tc.spoil != nil {
				tc.spoil(w, h)
			}
			w.builds.Store(0)
			got, err := w.read(h, tc.how)
			if tc.fails {
				if err == nil {
					t.Fatal("damaged bytes read as the object's")
				}
				got, err = w.read(h, tc.how)
			}
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("read %d bytes, %v; the object's: %v", len(got), err, bytes.Equal(got, want))
			}
			if built := w.builds.Load() > 0; built != tc.built {
				t.Errorf("built: %v, want %v", built, tc.built)
			}
			if kept := w.has(h); kept != tc.kept {
				t.Errorf("a copy after: %v, want %v", kept, tc.kept)
			}
		})
	}
}

// TestCopiesShared has two archives of a store open, both having looked at its copies, and
// checks one goes by what the other then does.
func TestCopiesShared(t *testing.T) {
	const size = 700_000
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		b    []reassemble.Option // the other's, w.a's beside
		do   func(w *copyWorld, b *reassemble.Archive, h reassemble.Hash)
		// built: reading h by b after runs its op; kept: h's copy is there before that
		built, kept bool
	}{
		{"made", nil, func(*copyWorld, *reassemble.Archive, reassemble.Hash) {}, false, true},
		{"trimmed", []reassemble.Option{reassemble.WithCopies(1)}, func(w *copyWorld, b *reassemble.Archive, _ reassemble.Hash) {
			w.check(b.TrimCopies())
			b.SetCopies(0)
		}, true, false},
		{"counted", []reassemble.Option{reassemble.WithCopies(size + 1)}, func(w *copyWorld, b *reassemble.Archive, h reassemble.Hash) {
			w.now = w.now.Add(time.Hour)
			w.a, b = b, w.a
			w.pkg(2, size)
			w.a = b
		}, true, false},
		{"none more made", []reassemble.Option{reassemble.WithCopies(0)}, func(w *copyWorld, b *reassemble.Archive, _ reassemble.Hash) {
			w.a, b = b, w.a
			w.pkg(2, size) // trims as it ends
			w.a = b
			w.check(w.a.TrimCopies())
		}, false, true},
		{"set to none", nil, func(w *copyWorld, b *reassemble.Archive, _ reassemble.Hash) {
			b.SetCopies(0)
			w.check(b.TrimCopies())
		}, false, true},
		{"lowered", nil, func(w *copyWorld, b *reassemble.Archive, _ reassemble.Hash) {
			b.SetCopies(1)
			w.check(b.TrimCopies())
		}, true, false},
		{"disk full", nil, func(w *copyWorld, b *reassemble.Archive, _ reassemble.Hash) {
			b.SetCopiesMinFree(1)
			w.check(b.TrimCopies())
		}, true, false},
		{"pinned", nil, func(w *copyWorld, b *reassemble.Archive, h reassemble.Hash) {
			_, err := w.a.PinCopies(ctx, true, "often read", h)
			w.check(err)
			b.SetCopies(1)
			w.check(b.TrimCopies())
		}, false, true},
		{"purged", nil, func(w *copyWorld, b *reassemble.Archive, _ reassemble.Hash) {
			w.check(w.st.DeleteRef("p1"))
			w.check(errors.Join(w.st.SetRetention(0), w.a.ReleasePins(), b.ReleasePins()))
			_, err := b.GC(ctx, reassemble.GCOptions{})
			w.check(err)
			_, err = b.Purge(ctx, reassemble.PurgeOptions{})
			w.check(err)
		}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newCopyWorld(t)
			b := newArchive(t, w.st, w.a.Registry(), append([]reassemble.Option{reassemble.WithCopiesMinFree(0), reassemble.WithPinLinger(0),
				reassemble.WithClock(func() time.Time { return w.now })}, tc.b...)...)
			if _, err := b.Copies(); err != nil {
				t.Fatal(err)
			}
			h, want := w.pkg(1, size)
			tc.do(w, b, h)
			if _, err := os.Stat(w.file(h)); (err == nil) != tc.kept {
				t.Errorf("its copy: %v, want kept %v", err, tc.kept)
			}
			if tc.name == "purged" {
				return
			}
			w.builds.Store(0)
			var got bytes.Buffer
			if err := b.Build(ctx, h, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
				t.Errorf("built %d bytes, %v", got.Len(), err)
			}
			if built := w.builds.Load() > 0; built != tc.built {
				t.Errorf("built: %v, want %v", built, tc.built)
			}
		})
	}
}

// hoardOp inverts its input's bytes, keeping the whole input it read for later ranges.
type hoardOp struct{ catOp }

func (hoardOp) ID() reassemble.OpID        { return reassemble.OpID{Name: "hoard", Version: 1} }
func (hoardOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1 << 30} }
func (o hoardOp) Build(ctx context.Context, env reassemble.Env, p json.RawMessage, in []reassemble.Input, size int64, w io.Writer) error {
	return o.BuildRange(ctx, env, p, in, size, 0, size, w)
}
func (hoardOp) BuildRange(_ context.Context, env reassemble.Env, _ json.RawMessage, in []reassemble.Input, size, off, n int64, w io.Writer) error {
	cache, cached := reassemble.CacheOf(env)
	var b []byte
	if cached {
		v, _ := cache.Get("input")
		b, _ = v.([]byte)
	}
	if b == nil {
		rc, err := in[0].OpenRange(0, size)
		if err != nil {
			return err
		}
		defer rc.Close()
		if b, err = io.ReadAll(rc); err != nil {
			return err
		}
		if cached {
			cache.Put("input", b, size)
		}
	}
	_, err := w.Write(invert(b[off : off+n]))
	return err
}

func invert(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = ^c
	}
	return out
}

// TestCopySpoiled has one archive keep, unread, what it built of a damaged copy, and another
// find and drop the copy: the first does not go on failing by what it keeps.
func TestCopySpoiled(t *testing.T) {
	const size, group = 700_000, 256 << 10 // damaged in the second group
	ctx := context.Background()
	w := newCopyWorld(t)
	w.check(w.a.Registry().RegisterOp(hoardOp{}))
	h, b := w.pkg(1, size)
	want := invert(b)
	d, err := w.a.Ingest(ctx, bytes.NewReader(want), reassemble.Hint{})
	w.check(err)
	_, err = w.st.PutRecipe(&reassemble.Recipe{Schema: 1, Target: reassemble.Target{ID: d.ID, Size: size}, Op: "hoard@1",
		Params: json.RawMessage("{}"), Inputs: []reassemble.InputSpec{reassemble.RefTo(h, size)}})
	w.check(err)
	w.check(w.st.TrashBlob(d.ID, "test"))
	w.damage(h)
	other := newArchive(t, w.st, w.a.Registry(), reassemble.WithCopiesMinFree(0))
	read := func(a *reassemble.Archive, off, n int64) error {
		r, err := a.OpenRange(ctx, d.ID, off, n)
		if err != nil {
			return err
		}
		defer r.Close()
		got, err := io.ReadAll(r)
		if err == nil && !bytes.Equal(got, want[off:off+n]) {
			t.Errorf("read wrong bytes at %d", off)
		}
		return err
	}
	w.check(read(w.a, 0, 100)) // keeps the whole of the copy
	if !w.has(h) {
		t.Fatal("the copy is gone too soon")
	}
	w.check(read(other, group, 100)) // finds it damaged
	if w.has(h) {
		t.Fatal("the damaged copy is kept")
	}
	if err := read(w.a, group, 100); err != nil {
		t.Errorf("read after another dropped the copy: %v", err)
	}
}

// TestCopyIsNoBlob checks nothing that decides what an object rests on, or proves it builds,
// takes a copy for it.
func TestCopyIsNoBlob(t *testing.T) {
	ctx := context.Background()
	w := newCopyWorld(t)
	h, want := w.pkg(1, 700_000)
	w.damage(h)
	w.builds.Store(0)
	if _, err := w.a.Verify(ctx, h, false); err != nil || w.builds.Load() == 0 {
		t.Errorf("Verify: %v with %d builds, want one and no error", err, w.builds.Load())
	}
	w.check(w.st.SetRetention(0))
	if _, err := w.a.GC(ctx, reassemble.GCOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.Purge(ctx, reassemble.PurgeOptions{}); err != nil {
		t.Fatal(err)
	}
	if !w.has(h) {
		t.Error("GC dropped a reached object's copy")
	}
	w.check(os.RemoveAll(filepath.Join(w.dir, "cache")))
	w.reopen()
	if got, err := w.read(h, "Build"); err != nil || !bytes.Equal(got, want) {
		t.Errorf("without its copy, after GC and purge: %v", err)
	}
	if p, err := w.a.Plan(h); err != nil || p.Source != "copy" {
		t.Errorf("Plan: %+v, %v, want its copy, made by that read", p, err)
	}

	w.check(w.st.DeleteRef("p1"))
	w.check(w.a.ReleasePins())
	if _, err := w.a.GC(ctx, reassemble.GCOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.Purge(ctx, reassemble.PurgeOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(w.file(h)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a purged object's copy: %v, want none", err)
	}
}

// TestCopyRoom checks which copies give way when there is room for two of three.
func TestCopyRoom(t *testing.T) {
	const size = 200_000
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		before func(w *copyWorld, hs []reassemble.Hash) // the third
		want   [3]bool
	}{
		{"oldest", nil, [3]bool{false, true, true}},
		{"unread", func(w *copyWorld, hs []reassemble.Hash) { _, err := w.read(hs[0], "Build"); w.check(err) }, [3]bool{true, false, true}},
		{"not pinned", func(w *copyWorld, hs []reassemble.Hash) {
			n, err := w.a.PinCopies(ctx, false, "often read", hs[0])
			if w.check(err); n != 1 {
				w.t.Fatalf("pinned %d, want 1", n)
			}
		}, [3]bool{true, false, true}},
		{"all pinned", func(w *copyWorld, hs []reassemble.Hash) {
			_, err := w.a.PinCopies(ctx, false, "often read", hs...)
			w.check(err)
		}, [3]bool{true, true, false}},
		{"unpinned", func(w *copyWorld, hs []reassemble.Hash) {
			_, err := w.a.PinCopies(ctx, false, "often read", hs...)
			w.check(err)
			n, err := w.a.UnpinCopies(ctx, hs...)
			if w.check(err); n != 2 {
				w.t.Fatalf("unpinned %d, want 2", n)
			}
		}, [3]bool{false, true, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newCopyWorld(t, reassemble.WithCopies(2*size+size/2))
			var hs []reassemble.Hash
			for i := range int64(3) {
				if i == 2 && tc.before != nil {
					tc.before(w, hs)
				}
				w.now = w.now.Add(24 * time.Hour)
				h, _ := w.pkg(i, size)
				hs = append(hs, h)
			}
			for i, h := range hs {
				if got := w.has(h); got != tc.want[i] {
					t.Errorf("copy %d kept: %v, want %v", i, got, tc.want[i])
				}
			}
			if tc.name == "all pinned" {
				if _, _, err := w.a.WarmCopies(ctx, hs[2]); !errors.Is(err, reassemble.ErrNoRoom) {
					t.Errorf("warming past pins: %v, want ErrNoRoom", err)
				}
			}
		})
	}
}

// TestCopyParts checks that of an object built fast from a slow one, only that is kept, and
// that a retainer's pin outlasts it going missing.
func TestCopyParts(t *testing.T) {
	ctx := context.Background()
	pin := retainerFunc(func(b reassemble.Built) (reassemble.Retention, string) {
		if b.Recipe.Op == "cat@1" && b.Size == 700_000 {
			return reassemble.RetainPin, "served"
		}
		return reassemble.RetainDrop, ""
	})
	w := newCopyWorld(t, reassemble.WithRetainer(pin))
	h, want := w.pkg(1, 700_000)
	head := w.st.Identity().Sum([]byte("head"))
	whole := append([]byte("head"), want...)
	d, err := w.a.Ingest(ctx, bytes.NewReader([]byte("head")), reassemble.Hint{})
	if w.check(err); d.ID != head {
		t.Fatal("not head")
	}
	op := reassemble.Recipe{Schema: 1, Target: reassemble.Target{ID: w.st.Identity().Sum(whole), Size: int64(len(whole))}, Op: "splice@1",
		Inputs: []reassemble.InputSpec{{Ref: &reassemble.Ref{ID: head, Size: 4}}, {Ref: &reassemble.Ref{ID: h, Size: int64(len(want))}}}}
	op.Params, err = json.Marshal(splice.Params{Segments: []splice.Segment{{0, 0, 4}, {1, 0, int64(len(want))}}})
	w.check(err)
	_, err = w.st.PutRecipe(&op)
	w.check(err)
	w.check(os.RemoveAll(filepath.Join(w.dir, "cache")))
	w.reopen()
	if c := w.copies()[h]; !c.Pinned || !c.Missing || c.Reason != "served" {
		t.Errorf("listed as %+v, want pinned and missing", c)
	}
	if n, b, err := w.a.WarmCopies(ctx, op.Target.ID); err != nil || n != 1 || b != 700_000 {
		t.Errorf("warmed %d copies of %d bytes, %v", n, b, err)
	}
	w.builds.Store(0)
	if got, err := w.read(op.Target.ID, "Open"); err != nil || !bytes.Equal(got, whole) || w.builds.Load() != 0 {
		t.Errorf("read: %v, %d builds", err, w.builds.Load())
	}
	if w.has(op.Target.ID) || !w.has(h) {
		t.Error("want a copy of the slow part alone")
	}
}

type retainerFunc func(b reassemble.Built) (reassemble.Retention, string)

func (f retainerFunc) Retain(b reassemble.Built) (reassemble.Retention, string) { return f(b) }
