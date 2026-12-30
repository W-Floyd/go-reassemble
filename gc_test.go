package reassemble_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// copyOp writes its one inline input back out: enough to let a recipe build its target, with
// a throughput that sets the recipe's estimated cost so domination can be exercised.
type copyOp struct {
	id      reassemble.OpID
	through float64
}

func (o copyOp) ID() reassemble.OpID        { return o.id }
func (o copyOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: o.through} }
func (o copyOp) Check(_ json.RawMessage, inputs []int64, size int64) error {
	if len(inputs) != 1 || inputs[0] != size {
		return errors.New("copy: one input of the target size")
	}
	return nil
}
func (copyOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, _ int64, w io.Writer) error {
	rc, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	_, err = io.Copy(w, rc)
	return err
}

func copyRecipe(t *testing.T, op string, body []byte, params string) *reassemble.Recipe {
	t.Helper()
	dg := reassemble.NewDigester(reassemble.DefaultHash)
	dg.Write(body)
	return &reassemble.Recipe{
		Schema: reassemble.SchemaVersion,
		Target: reassemble.TargetOf(dg.Sum()),
		Op:     op,
		Params: json.RawMessage(params),
		Inputs: []reassemble.InputSpec{{Data: body}},
	}
}

func by(analyzer string, r *reassemble.Recipe) *reassemble.Recipe {
	r.Meta = &reassemble.Meta{Analyzer: analyzer}
	return r
}

func TestPruneRecipes(t *testing.T) {
	body := []byte("the object these recipes all build, byte for byte")
	dg := reassemble.NewDigester(reassemble.DefaultHash)
	dg.Write(body)
	target := dg.Sum().ID

	tests := []struct {
		name    string
		recipes []*reassemble.Recipe // all for the same target
		pruned  int
		kept    []string // ops that must remain, in any order
	}{
		{
			// Same inline input, so neither needs anything the other does not; the faster op
			// wins and the slower recipe is dropped.
			name: "cheaper op wins",
			recipes: []*reassemble.Recipe{
				copyRecipe(t, "copy-fast@1", body, "{}"),
				copyRecipe(t, "copy-slow@1", body, "{}"),
			},
			pruned: 1,
			kept:   []string{"copy-fast@1"},
		},
		{
			// Equal cost and inputs: one of the pair survives, the other goes, so an object is
			// never left with redundant equals.
			name: "equal recipes keep one",
			recipes: []*reassemble.Recipe{
				copyRecipe(t, "copy-fast@1", body, "{}"),
				copyRecipe(t, "copy-fast@1", body, `{"salt":1}`),
			},
			pruned: 1,
			kept:   []string{"copy-fast@1"},
		},
		{
			// An unregistered op is never costed, so it neither drops nor is dropped: the
			// registered recipe stays beside it untouched.
			name: "unregistered op is left alone",
			recipes: []*reassemble.Recipe{
				copyRecipe(t, "copy-fast@1", body, "{}"),
				copyRecipe(t, "ghost@1", body, "{}"),
			},
			pruned: 0,
			kept:   []string{"copy-fast@1", "ghost@1"},
		},
		{
			// The newer version's is what is listed, and rescan would add it again.
			name: "an older version's does not drop a newer's",
			recipes: []*reassemble.Recipe{
				by("a@1", copyRecipe(t, "copy-fast@1", body, "{}")),
				by("a@2", copyRecipe(t, "copy-slow@1", body, "{}")),
			},
			pruned: 0,
			kept:   []string{"copy-fast@1", "copy-slow@1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(copyOp{reassemble.OpID{Name: "copy-fast", Version: 1}, 1 << 30}); err != nil {
				t.Fatal(err)
			}
			if err := reg.RegisterOp(copyOp{reassemble.OpID{Name: "copy-slow", Version: 1}, 1 << 10}); err != nil {
				t.Fatal(err)
			}
			for _, r := range tt.recipes {
				if _, err := st.PutRecipe(r); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.SetRef("obj", target); err != nil {
				t.Fatal(err)
			}
			a := newArchive(t, st, reg, reassemble.WithLog(t.Logf))
			rep, err := a.GC(context.Background(), reassemble.GCOptions{PruneRecipes: true})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Pruned != tt.pruned {
				t.Errorf("pruned %d, want %d", rep.Pruned, tt.pruned)
			}
			rs, err := st.Recipes(target)
			if err != nil {
				t.Fatal(err)
			}
			var ops []string
			for _, r := range rs {
				ops = append(ops, r.Op)
			}
			if !sameSet(ops, tt.kept) {
				t.Errorf("kept %v, want %v", ops, tt.kept)
			}
			// Whatever survives, the object still builds byte for byte.
			var got bytes.Buffer
			if err := a.Build(context.Background(), target, &got); err != nil || !bytes.Equal(got.Bytes(), body) {
				t.Fatalf("rebuild differs (%v)", err)
			}
		})
	}
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]int{}
	for _, s := range a {
		m[s]++
	}
	for _, s := range b {
		m[s]--
	}
	for _, n := range m {
		if n != 0 {
			return false
		}
	}
	return true
}

func catRecipe(t *testing.T, st reassemble.Store, body []byte, inputs ...reassemble.InputSpec) *reassemble.Recipe {
	t.Helper()
	return &reassemble.Recipe{
		Schema: reassemble.SchemaVersion,
		Target: reassemble.TargetOf(st.Identity().Digests(body)),
		Op:     "cat@1",
		Params: json.RawMessage("{}"),
		Inputs: inputs,
	}
}

// putBlob stores b through the Store interface, so a test runs against any store.
func putBlob(t *testing.T, st reassemble.Store, b []byte) reassemble.Digests {
	t.Helper()
	f, err := st.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	dg := reassemble.NewDigester(st.Identity())
	if _, err := io.MultiWriter(f, dg).Write(b); err != nil {
		t.Fatal(err)
	}
	d := dg.Sum()
	if err := st.AdoptBlob(f, d); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestGC sweeps a store holding one referenced object and some unreferenced ones: what no
// ref reaches goes, with its recipes, aliases, paths, heads and analyses, and the referenced
// object still builds.
func TestGC(t *testing.T) {
	hour := time.Hour
	type store struct {
		st    reassemble.Store
		kept  reassemble.Hash // the referenced object, cat("H", A)
		a     reassemble.Hash // its blob input
		hblob reassemble.Hash // "H" as a blob, used only by a dominated recipe for kept
		loose reassemble.Hash // an unreferenced object, cat("U", C)
		b, c  reassemble.Hash // unreferenced blobs; c is loose's input
		bMD5  reassemble.Digest
	}
	var headB reassemble.Hash // filed under it with b's size: b, and a beside it
	setup := func(t *testing.T, st reassemble.Store) store {
		a := putBlob(t, st, []byte("aaaaaaaa"))
		b := putBlob(t, st, []byte("bbbbbbbbbbbb"))
		c := putBlob(t, st, []byte("cccc"))
		h := putBlob(t, st, []byte("H"))
		kept := catRecipe(t, st, []byte("Haaaaaaaa"), reassemble.InputSpec{Data: []byte("H")}, reassemble.RefTo(a.ID, a.Size))
		// Needs the "H" blob as well as A, and costs more: the first recipe dominates it.
		wider := catRecipe(t, st, []byte("Haaaaaaaa"), reassemble.RefTo(h.ID, h.Size), reassemble.RefTo(a.ID, a.Size))
		loose := catRecipe(t, st, []byte("Ucccc"), reassemble.InputSpec{Data: []byte("U")}, reassemble.RefTo(c.ID, c.Size))
		for _, r := range []*reassemble.Recipe{kept, wider, loose} {
			if _, err := st.PutRecipe(r); err != nil {
				t.Fatal(err)
			}
		}
		bMD5 := md5.Sum([]byte("bbbbbbbbbbbb"))
		if err := errors.Join(st.SetRef("keep", kept.Target.ID), st.SetRef("again", kept.Target.ID),
			st.AddAliases(b.ID, b.Size, []reassemble.Alias{{Kind: reassemble.KindMD5, Digest: bMD5[:]}}),
			st.AddPath("b.bin", b.ID), st.AddPath("b.bin", a.ID),
			st.AddHead(headB, b.Size, b.ID), st.AddHead(headB, b.Size, a.ID),
			st.AddSignature(b.ID, []byte("b"), []byte("b's anchors"), []uint64{1, 2}), st.AddSignature(a.ID, []byte("a"), nil, []uint64{2}),
			st.AddAnchors(b.ID, []uint64{9}, 1), st.AddAnchors(b.ID, []uint64{1, 2, 3}, 1), st.AddAnchors(a.ID, []uint64{2}, 4),
			st.AddTried(b.ID, "", []string{"x@1"})); err != nil {
			t.Fatal(err)
		}
		return store{st, kept.Target.ID, a.ID, h.ID, loose.Target.ID, b.ID, c.ID,
			reassemble.Digest{Kind: reassemble.KindMD5, Hex: hex.EncodeToString(bMD5[:]), Size: reassemble.NoSize}}
	}
	stores := []struct {
		name string
		open func(t *testing.T) reassemble.Store
	}{
		{"memstore", func(*testing.T) reassemble.Store { return memstore.New() }},
		{"fsstore", func(t *testing.T) reassemble.Store {
			st, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			return st
		}},
	}
	tests := []struct {
		name    string
		opts    reassemble.GCOptions
		swept   int // objects
		gone    func(s store) []reassemble.Hash
		refs    func(s store) error
		recipes int // swept
	}{
		{"sweep", reassemble.GCOptions{}, 3, func(s store) []reassemble.Hash { return []reassemble.Hash{s.loose, s.b, s.c} }, nil, 1},
		// Dropping the wider recipe leaves the "H" blob unreached, so it is swept too.
		{"prune, then sweep", reassemble.GCOptions{PruneRecipes: true}, 4,
			func(s store) []reassemble.Hash { return []reassemble.Hash{s.loose, s.b, s.c, s.hblob} }, nil, 1},
		{"dry run", reassemble.GCOptions{PruneRecipes: true, DryRun: true}, 4, func(store) []reassemble.Hash { return nil }, nil, 1},
		{"a ref moved from an object", reassemble.GCOptions{}, 1, func(s store) []reassemble.Hash { return []reassemble.Hash{s.b} },
			func(s store) error {
				return errors.Join(s.st.SetRef("moved", s.loose), s.st.SetRef("moved", s.a), s.st.DeleteRef("moved"))
			}, 0},
		{"a ref deleted", reassemble.GCOptions{}, 1, func(s store) []reassemble.Hash { return []reassemble.Hash{s.b} },
			func(s store) error { return errors.Join(s.st.SetRef("gone", s.loose), s.st.DeleteRef("gone")) }, 0},
		{"a ref just deleted, all asked for", reassemble.GCOptions{Older: new(time.Duration)}, 3, func(s store) []reassemble.Hash { return []reassemble.Hash{s.loose, s.b, s.c} },
			func(s store) error { return errors.Join(s.st.SetRef("gone", s.loose), s.st.DeleteRef("gone")) }, 1},
		{"a ref just deleted, all asked for, dry run", reassemble.GCOptions{Older: new(time.Duration), DryRun: true}, 3, func(store) []reassemble.Hash { return nil },
			func(s store) error { return errors.Join(s.st.SetRef("gone", s.loose), s.st.DeleteRef("gone")) }, 1},
		{"a ref just deleted, older asked for", reassemble.GCOptions{Older: &hour}, 1, func(s store) []reassemble.Hash { return []reassemble.Hash{s.b} },
			func(s store) error {
				return errors.Join(s.st.SetRef("gone", s.loose), s.st.DeleteRef("gone"), s.st.SetRetention(0))
			}, 0},
		{"a ref moved back, all asked for", reassemble.GCOptions{Older: new(time.Duration)}, 1, func(s store) []reassemble.Hash { return []reassemble.Hash{s.b} },
			func(s store) error {
				return errors.Join(s.st.SetRef("moved", s.loose), s.st.SetRef("moved", s.a), s.st.SetRef("moved", s.loose))
			}, 0},
		{"a ref deleted, past the retention", reassemble.GCOptions{}, 3, func(s store) []reassemble.Hash { return []reassemble.Hash{s.loose, s.b, s.c} },
			func(s store) error {
				return errors.Join(s.st.SetRef("gone", s.loose), s.st.DeleteRef("gone"), s.st.SetRetention(0))
			}, 1},
	}
	for _, sto := range stores {
		for _, tt := range tests {
			t.Run(sto.name+"/"+tt.name, func(t *testing.T) {
				s := setup(t, sto.open(t))
				if tt.refs != nil {
					if err := tt.refs(s); err != nil {
						t.Fatal(err)
					}
				}
				reg := reassemble.NewRegistry()
				if err := reg.RegisterOp(catOp{}); err != nil {
					t.Fatal(err)
				}
				var mu sync.Mutex
				ended := map[string]reassemble.TaskStatus{}
				a := newArchive(t, s.st, reg, reassemble.WithLog(t.Logf), reassemble.WithObserver(func(e reassemble.Event) {
					if te, ok := e.(reassemble.TaskEnded); ok && te.Status.Kind == "gc" {
						mu.Lock()
						ended[te.Status.Name] = te.Status
						mu.Unlock()
					}
				}))
				ctx := context.Background()
				rep, err := a.GC(ctx, tt.opts)
				if err != nil {
					t.Fatal(err)
				}
				// Each stage a task, counted: none left at a bare phase name.
				counted := func(name string, total bool) bool {
					st, ok := ended[name]
					return ok && st.Done > 0 && (!total || st.Done == st.Total)
				}
				_, walks := s.st.(reassemble.Walker)
				if _, ok := ended["store"]; !ok || !counted("reading recipes", walks) || !counted("listing blobs", false) ||
					tt.opts.PruneRecipes != counted("pruning", true) || !tt.opts.DryRun != counted("deleting", true) {
					t.Errorf("gc's tasks: %+v", ended)
				}
				if rep.Swept != tt.swept || rep.SweptRecipes != tt.recipes {
					t.Errorf("swept %d objects, %d recipes; want %d, %d", rep.Swept, rep.SweptRecipes, tt.swept, tt.recipes)
				}
				gone := tt.gone(s)
				for _, h := range []reassemble.Hash{s.kept, s.a, s.loose, s.b, s.c, s.hblob} {
					if ok, _ := a.Exists(h); ok == slices.Contains(gone, h) {
						t.Errorf("%s exists: %v", h, ok)
					}
				}
				// What the store recorded about b goes with it; a's path and head entries stay.
				bGone := slices.Contains(gone, s.b)
				hs, _ := s.st.Lookup(s.bMD5)
				paths, _ := s.st.Paths("b.bin")
				heads, _ := s.st.Heads(headB, 12)
				tried, _ := s.st.Tried(s.b, "")
				sig, _ := s.st.Signature(s.b)
				sigAnchors, _ := s.st.SignatureAnchors(s.b)
				type signedRow struct {
					size     int
					anchored bool
				}
				signed := map[reassemble.Hash]signedRow{}
				s.st.Signed(func(h reassemble.Hash, size int, anchored bool) error {
					signed[h] = signedRow{size, anchored}
					return nil
				})
				wantSigned := map[reassemble.Hash]signedRow{s.a: {1, false}}
				if !bGone {
					wantSigned[s.b] = signedRow{1, true}
				}
				similar, _ := s.st.Similar([]uint64{1, 2}, 10)
				holders, _ := s.st.AnchorHolders([]uint64{1, 2, 3}, 1, 8, 10)
				// Key 2 is held by a and b: over a cap of 1, it counts for neither.
				capped, _ := s.st.AnchorHolders([]uint64{2}, 1, 1, 10)
				replaced, _ := s.st.AnchorHolders([]uint64{9}, 1, 8, 10)
				// Asked by a sample whose keys stand for 8 each, every key held counts 8.
				weighted, _ := s.st.AnchorHolders([]uint64{1, 2, 3}, 8, 8, 10)
				if (len(hs) == 0) != bGone || slices.Contains(paths, s.b) == bGone || !slices.Contains(paths, s.a) ||
					slices.Contains(heads, s.b) == bGone || !slices.Contains(heads, s.a) || (len(tried) == 0) != bGone ||
					(sig == nil) != bGone || (sigAnchors == nil) != bGone || !maps.Equal(signed, wantSigned) ||
					slices.Contains(similar, s.b) == bGone || !slices.Contains(similar, s.a) ||
					!bGone && similar[0] != s.b || // most band keys shared first
					slices.Contains(holders, s.b) == bGone || !slices.Contains(holders, s.a) || holders[0] != s.a || // its one key stands for 4, b's three for one each
					slices.Contains(capped, s.a) == !bGone || len(replaced) > 0 || !bGone && weighted[0] != s.b {
					t.Errorf("records of b: md5 %v, paths %v, heads %v, tried %v, signature %q, its anchors %q, signed %v, similar %v, anchor holders %v (capped %v)", hs, paths, heads, tried, sig, sigAnchors, signed, similar, holders, capped)
				}
				// Parents lists what still has a recipe taking the input: a is kept's input by both
				// its recipes, but listed once; "H" only by the dominated one; c only by loose.
				pruned := tt.opts.PruneRecipes && !tt.opts.DryRun
				for in, want := range map[reassemble.Hash][]reassemble.Hash{
					s.a:     {s.kept},
					s.hblob: map[bool][]reassemble.Hash{false: {s.kept}}[pruned],
					s.c:     map[bool][]reassemble.Hash{false: {s.loose}}[slices.Contains(gone, s.loose)],
					s.b:     nil,
				} {
					if got, err := a.Parents(in); err != nil || !slices.Equal(got, want) {
						t.Errorf("parents of %s: %v, %v; want %v", in, got, err, want)
					}
				}
				// Refs by object: two names for kept, none for what nothing names.
				for h, want := range map[reassemble.Hash][]string{s.kept: {"again", "keep"}, s.a: nil} {
					if got, err := a.RefsOf(h); err != nil || !slices.Equal(got, want) {
						t.Errorf("refs of %s: %v, %v; want %v", h, got, err, want)
					}
				}
				var got bytes.Buffer
				if err := a.Build(ctx, s.kept, &got); err != nil || got.String() != "Haaaaaaaa" {
					t.Fatalf("the referenced object no longer builds: %q (%v)", got.String(), err)
				}
				if len(gone) == 0 {
					return
				}
				back, err := a.Restore(ctx, gone)
				if err != nil || len(back.Lost)+len(back.Damaged)+len(back.Left) > 0 {
					t.Fatalf("restored: %+v, %v", back, err)
				}
				for _, h := range gone {
					if _, err := a.Verify(ctx, h, false); err != nil {
						t.Errorf("restored: %v", err)
					}
				}
				if paths, _ := s.st.Paths("b.bin"); !slices.Contains(paths, s.b) {
					t.Errorf("restored paths: %v", paths)
				}
			})
		}
	}
}

// TestGCBesideIngest stores an object and sets its ref, leaving nothing pinned, after GC has
// read the recipes and before it collects.
func TestGCBesideIngest(t *testing.T) {
	for _, name := range []string{"mem", "fs"} {
		t.Run(name, func(t *testing.T) {
			var st reassemble.Store = memstore.New()
			if name == "fs" {
				fs, err := fsstore.Init(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer fs.Close()
				st = fs
			}
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(catOp{}); err != nil {
				t.Fatal(err)
			}
			var h reassemble.Hash
			a := newArchive(t, st, reg, reassemble.WithObserver(func(e reassemble.Event) {
				if te, ok := e.(reassemble.TaskEnded); !ok || te.Status.Name != "reading recipes" || h != (reassemble.Hash{}) {
					return
				}
				in := putBlob(t, st, []byte("aaaaaaaa"))
				r := catRecipe(t, st, []byte("Haaaaaaaa"), reassemble.InputSpec{Data: []byte("H")}, reassemble.RefTo(in.ID, in.Size))
				h = r.Target.ID
				if _, err := st.PutRecipe(r); err != nil {
					t.Error(err)
				}
				if err := st.SetRef("new", h); err != nil {
					t.Error(err)
				}
			}))
			rep, err := a.GC(context.Background(), reassemble.GCOptions{})
			if err != nil || rep.Swept != 0 {
				t.Errorf("swept %+v, %v", rep, err)
			}
			if _, err := a.Verify(context.Background(), h, false); err != nil {
				t.Error(err)
			}
		})
	}
}
