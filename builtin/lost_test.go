package builtin

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
	antar "github.com/W-Floyd/go-reassemble/analyze/tar"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// ring is images, tars stored whole as if by a build without tar's analyzer, each holding a
// root whose bytes the one before it holds too, inside another file; and each root stored as
// a delta of that image, as pack leaves it. The images opened, each needs the next, round to
// itself.
type ring struct {
	st    reassemble.Store
	image []file
	root  []file
}

func tarred(t *testing.T, fs ...file) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range fs {
		if err := w.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.data))}); err != nil {
			t.Fatal(err)
		}
		w.Write(f.data)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func noAnalyzers(t *testing.T) *reassemble.Registry {
	t.Helper()
	reg := reassemble.NewRegistry()
	for _, op := range Ops() {
		if err := reg.RegisterOp(op); err != nil {
			t.Fatal(err)
		}
	}
	return reg
}

func newRing(t *testing.T, st reassemble.Store, n int) ring {
	t.Helper()
	ctx := context.Background()
	const size = 200 << 10
	r := ring{st: st}
	rnd := rand.New(rand.NewSource(1))
	for i := range n {
		b := make([]byte, size)
		rnd.Read(b)
		r.root = append(r.root, file{fmt.Sprint("root", i), b})
	}
	a := newArchive(t, st, noAnalyzers(t))
	for i := range n {
		next := r.root[(i+1)%n].data
		r.image = append(r.image, file{fmt.Sprint("image", i), tarred(t, file{"root", r.root[i].data}, file{"other", append([]byte{byte(i)}, next...)})})
		for _, f := range []file{r.image[i], r.root[i]} {
			d, err := a.Ingest(ctx, bytes.NewReader(f.data), reassemble.Hint{Path: f.name})
			if err != nil {
				t.Fatal(err)
			}
			if err := st.SetRef(f.name, d.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i := range n {
		root, im := r.root[(i+1)%n].data, r.image[i].data
		at := bytes.LastIndex(im, root)
		params := json.RawMessage(fmt.Sprintf(`{"segments":[[0,%d,%d]]}`, at, size))
		if _, err := st.PutRecipe(&reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.Target{ID: ref(root).Ref.ID, Size: size}, Op: "splice@1",
			Params: params, Inputs: []reassemble.InputSpec{ref(im)}, Meta: &reassemble.Meta{Analyzer: "delta"}}); err != nil {
			t.Fatal(err)
		}
		if err := st.TrashBlob(ref(root).Ref.ID, "test"); err != nil {
			t.Fatal(err)
		}
	}
	r.builds(t, "as packed")
	return r
}

// builds checks every ref builds, and that Unbuildable agrees.
func (r ring) builds(t *testing.T, after string) {
	t.Helper()
	a := newArchive(t, r.st, Registry())
	for _, f := range slices.Concat(r.image, r.root) {
		var b bytes.Buffer
		if err := a.Build(context.Background(), ref(f.data).Ref.ID, &b); err != nil || !bytes.Equal(b.Bytes(), f.data) {
			t.Fatalf("after %s: %s: built wrong, %v", after, f.name, err)
		}
	}
	if rep, err := a.Unbuildable(context.Background()); err != nil || len(rep.Objects)+len(rep.Refs) > 0 {
		t.Fatalf("after %s: unbuildable: %+v, %v", after, rep, err)
	}
}

func eachStore(t *testing.T, fn func(*testing.T, reassemble.Store)) {
	t.Run("memstore", func(t *testing.T) { fn(t, memstore.New()) })
	t.Run("fsstore", func(t *testing.T) {
		st, err := fsstore.Init(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		fn(t, st)
	})
}

// TestPassesKeepAllBuilding runs every pass over rings of images: a rescan opens them, and
// frees what it can, but not the last thing one is built from, however far round.
func TestPassesKeepAllBuilding(t *testing.T) {
	ctx := context.Background()
	for _, n := range []int{1, 2, 3, 5} {
		for _, jobs := range []int{1, 8} {
			t.Run(fmt.Sprintf("%d images, %d at once", n, jobs), func(t *testing.T) {
				eachStore(t, func(t *testing.T, st reassemble.Store) {
					r := newRing(t, st, n)
					a := newArchive(t, st, Registry(), reassemble.WithConcurrency(jobs))
					rep, err := a.Rescan(ctx)
					var size int64
					for _, f := range r.image {
						size += int64(len(f.data))
					}
					// One at a time, each finds the roots built through it, and keeps those.
					if err != nil || rep.Decomposed != n || rep.Trashed == 0 || jobs == 1 && rep.Trashed != size {
						t.Fatalf("rescan: %+v, %v", rep, err)
					}
					r.builds(t, "rescan")
					for _, step := range []struct {
						name string
						run  func() error
					}{
						{"prove", func() error { _, err := a.Prove(ctx); return err }},
						{"pack", func() error { _, err := a.Pack(ctx); return err }},
						{"gc", func() error {
							_, err := a.GC(ctx, reassemble.GCOptions{PruneRecipes: true, PruneSuperseded: true})
							return err
						}},
						{"redo", func() error { _, err := a.Redo(ctx, "tar"); return err }},
						{"rescan again", func() error { _, err := a.Rescan(ctx); return err }},
					} {
						if err := step.run(); err != nil {
							t.Fatalf("%s: %v", step.name, err)
						}
						r.builds(t, step.name)
					}
				})
			})
		}
	}
}

// TestRescansAtOnceKeepAllBuilding has an archive each, as processes have, rescan the images
// of a ring at once: neither sees what the other is about to delete until it has committed.
func TestRescansAtOnceKeepAllBuilding(t *testing.T) {
	const n = 3
	for run := range 5 {
		t.Run(fmt.Sprint(run), func(t *testing.T) {
			dir := t.TempDir()
			st, err := fsstore.Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			r := newRing(t, st, n)
			var g errgroup.Group
			for i := range n {
				own, err := fsstore.Open(dir)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { own.Close() })
				a := newArchive(t, own, Registry())
				g.Go(func() error {
					_, err := a.RescanOf(context.Background(), []reassemble.Hash{ref(r.image[i].data).Ref.ID})
					return err
				})
			}
			if err := g.Wait(); err != nil {
				t.Fatal(err)
			}
			r.builds(t, "rescans at once")
		})
	}
}

// loss is how a blob is lost.
type loss string

const (
	loseRow  loss = ""
	loseFile loss = "file missing"
	cutFile  loss = "file cut short"
	rotFile  loss = "file changed in place, and verified"
)

// needs skips a store with no files to lose.
func (l loss) needs(t *testing.T, st reassemble.Store) {
	if _, ok := st.(*fsstore.Store); !ok && l != loseRow {
		t.Skip("no files")
	}
}

// of loses h's blob, if it is one.
func (l loss) of(t *testing.T, st reassemble.Store, h reassemble.Hash) {
	t.Helper()
	if l == loseRow {
		if err := st.TrashBlob(h, "test"); err != nil {
			t.Fatal(err)
		}
		return
	}
	p, _, err := st.(*fsstore.Store).BlobFile(h)
	if errors.Is(err, reassemble.ErrNotFound) {
		return
	}
	if err != nil || p == "" {
		t.Fatalf("%s is in no file: %v", h, err)
	}
	if l == rotFile {
		rot(t, p)
		a := reassemble.New(st, Registry())
		defer a.Close()
		if _, err := a.Verify(context.Background(), h, false); err == nil {
			t.Fatalf("%s verifies, its file changed", h)
		}
		return
	}
	if l == loseFile {
		err = os.Remove(p)
	} else if err = os.Chmod(p, 0o644); err == nil {
		err = os.Truncate(p, 1000)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// rot changes a byte in the middle of file p.
func rot(t *testing.T, p string) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 1
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestDamagedMember stores a member, loses its file but not its row, and has the store open a
// tar that holds it: the tar's bytes are the last copy, and are kept, or repair the member.
func TestDamagedMember(t *testing.T) {
	ctx := context.Background()
	member := make([]byte, 320<<10)
	rand.New(rand.NewSource(7)).Read(member)
	pkg := tarred(t, file{"m", member}, file{"x", []byte("x")})
	for _, l := range []loss{loseFile, cutFile, rotFile} {
		for _, tt := range []struct {
			name     string
			rescan   bool // the tar was stored whole, and is opened by a rescan
			pipe     bool
			decoding bool // the tar is gzipped
		}{
			{name: "ingest"},
			{name: "ingest through a pipe", pipe: true},
			{name: "ingest of a gzip", decoding: true},
			{name: "rescan", rescan: true},
		} {
			t.Run(string(l)+", "+tt.name, func(t *testing.T) {
				st, err := fsstore.Init(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { st.Close() })
				a := newArchive(t, st, Registry())
				data := pkg
				if tt.decoding {
					data = makeGzip(pkg)
				}
				if tt.rescan {
					mustIngest(t, newArchive(t, st, noAnalyzers(t)), data)
				}
				m := mustIngest(t, a, member)
				if err := st.SetRef("m", m); err != nil {
					t.Fatal(err)
				}
				l.of(t, st, m)
				rep, err := a.Unbuildable(ctx)
				if err != nil || len(rep.Refs) != 1 || rep.Refs[0].ID != m || rep.Refs[0].Builds {
					t.Errorf("unbuildable: %+v, %v; want the member's ref", rep, err)
				}
				if l != rotFile && (len(rep.Objects) != 1 || rep.Objects[0].ID != m || rep.Objects[0].Size != 327680) { // else its row is gone too
					t.Errorf("unbuildable: %+v; want the member", rep)
				}
				if tt.rescan {
					if rep, err := a.RescanOf(ctx, []reassemble.Hash{ref(data).Ref.ID}); err != nil || rep.Decomposed != 1 {
						t.Fatalf("rescan: %+v, %v", rep, err)
					}
				} else {
					var in io.Reader = bytes.NewReader(data)
					if tt.pipe {
						in = bytes.NewBuffer(data)
					}
					if _, err := a.Ingest(ctx, in, reassemble.Hint{Path: "pkg"}); err != nil {
						t.Fatal(err)
					}
				}
				b := newArchive(t, st, Registry())
				for name, want := range map[string][]byte{"the package": data, "the member": member} {
					var got bytes.Buffer
					if err := b.Build(ctx, ref(want).Ref.ID, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
						t.Errorf("%s: built wrong, %v", name, err)
					}
				}
				if rep, err := b.Unbuildable(ctx); err != nil || len(rep.Objects) > 0 {
					t.Errorf("after: unbuildable: %+v, %v", rep, err)
				}
				tot, err := st.Totals()
				var stored int64
				st.StoredSizes(func(_ reassemble.Hash, n int64) error { stored += n; return nil })
				if err != nil || tot.Stored != stored {
					t.Errorf("totals %+v, %v; stored %d", tot, err, stored)
				}
			})
		}
	}
}

// newerTar is tar's analyzer at a later version, which a rescan offers every tar again.
type newerTar struct{ antar.Analyzer }

func (newerTar) ID() reassemble.OpID { return reassemble.OpID{Name: "tar", Version: 99} }

// TestRepair loses the bytes a ring of images is built from, as a rescan once did: what is
// lost is found, a rescan passes over it or brings it back, and ingesting a file that holds an image, some
// containers deep, brings back all of it.
func TestRepair(t *testing.T) {
	ctx := context.Background()
	deep := func(r ring) []byte {
		return tarred(t, file{"b.tar", tarred(t, file{"x", []byte("x")}, r.image[0])}, file{"y", []byte("y")})
	}
	for _, tt := range []struct {
		name string
		lose loss // "" is loseRow
		file func(r ring) []byte
		pipe bool // read once
		new  bool // the file was not stored before
	}{
		{name: "the image", file: func(r ring) []byte { return r.image[0].data }},
		{name: "two containers deep", file: deep},
		{name: "a root", file: func(r ring) []byte { return r.root[1].data }},
		{name: "through a pipe", file: deep, pipe: true},
		{name: "a new file", file: deep, new: true},
		{name: "the image, files missing", lose: loseFile, file: func(r ring) []byte { return r.image[0].data }},
		{name: "the image, files cut short", lose: cutFile, file: func(r ring) []byte { return r.image[0].data }},
		{name: "the image, files changed", lose: rotFile, file: func(r ring) []byte { return r.image[0].data }},
		{name: "two containers deep, files changed", lose: rotFile, file: deep},
		{name: "two containers deep, files missing", lose: loseFile, file: deep},
		{name: "a new file, through a pipe, files cut short", lose: cutFile, file: func(r ring) []byte { return tarred(t, r.image[0], file{"new", []byte("new")}) }, pipe: true, new: true},
		{name: "a new file, through a pipe", file: func(r ring) []byte { return tarred(t, r.image[0], file{"new", []byte("new")}) }, pipe: true, new: true},
	} {
		for keep, kept := range []string{"image0", "image1", "root0", "root1"} {
			t.Run(tt.name+", from "+kept, func(t *testing.T) {
				eachStore(t, func(t *testing.T, st reassemble.Store) {
					tt.lose.needs(t, st)
					r := newRing(t, st, 2)
					pkg := tt.file(r)
					old := pkg
					if tt.new {
						old = tarred(t, r.image[0], file{"z", []byte("z")})
					}
					a := reassemble.New(st, Registry())
					defer a.Close()
					pd, err := a.Ingest(ctx, bytes.NewReader(old), reassemble.Hint{Path: "pkg"})
					if err != nil {
						t.Fatal(err)
					}
					if err := st.SetRef("pkg", pd.ID); err != nil {
						t.Fatal(err)
					}
					if err := st.SetRef("apart", mustIngest(t, a, []byte("apart"))); err != nil {
						t.Fatal(err)
					}
					if _, err := a.Rescan(ctx); err != nil {
						t.Fatal(err)
					}
					// Which one it leaves as bytes, all built from it, is a race: here, kept.
					all := slices.Concat(r.image, r.root)
					tmp, err := st.CreateBlobTemp()
					if err != nil {
						t.Fatal(err)
					}
					if _, err := tmp.Write(all[keep].data); err != nil {
						t.Fatal(err)
					}
					if err := st.AdoptBlob(tmp, reassemble.Digests(*ref(all[keep].data).Ref)); err != nil {
						t.Fatal(err)
					}
					for i, f := range all {
						if i != keep {
							if err := st.TrashBlob(ref(f.data).Ref.ID, "test"); err != nil {
								t.Fatal(err)
							}
						}
					}
					r.builds(t, "rescan")
					lost := map[reassemble.Hash]bool{}
					for _, f := range all {
						h := ref(f.data).Ref.ID
						lost[h] = true
						tt.lose.of(t, st, h)
					}
					rep, err := a.Unbuildable(ctx)
					if err != nil {
						t.Fatal(err)
					}
					for h := range lost {
						if !slices.ContainsFunc(rep.Objects, func(x reassemble.Target) bool { return x.ID == h }) {
							t.Errorf("%s not found lost", h)
						}
					}
					var names []string
					for _, f := range rep.Refs {
						names = append(names, f.Name)
						if f.Builds {
							t.Errorf("%s said to build", f.Name)
						}
					}
					if want := []string{"image0", "image1", "pkg", "root0", "root1"}; !slices.Equal(names, want) {
						t.Errorf("refs %q, want %q", names, want)
					}

					reg := Registry()
					if err := reg.RegisterAnalyzer(newerTar{}, 1000); err != nil {
						t.Fatal(err)
					}
					b := reassemble.New(st, reg)
					defer b.Close()
					whole := tarred(t, file{"w", []byte("w")})
					if err := st.SetRef("whole", mustIngest(t, a, whole)); err != nil {
						t.Fatal(err)
					}
					rep2, err := b.Rescan(ctx)
					if err != nil || rep2.Revised == 0 {
						t.Errorf("rescan over what is lost: %+v, %v", rep2, err)
					}
					// It passes over an image, or brings it back: the other holds its root too.
					if im := r.image[1].data; !slices.Contains(rep2.Unbuildable, ref(im).Ref.ID) {
						var got bytes.Buffer
						if err := b.Build(ctx, ref(im).Ref.ID, &got); err != nil || !bytes.Equal(got.Bytes(), im) {
							t.Errorf("rescan neither passed over image1 nor brought it back: %+v, %v", rep2, err)
						}
					}

					var in io.Reader = bytes.NewReader(pkg)
					if tt.pipe {
						in = bytes.NewBuffer(pkg)
					}
					d, err := a.Ingest(ctx, in, reassemble.Hint{Path: "pkg"})
					if err != nil {
						t.Fatal(err)
					}
					if whole, err := storedWhole(st, d.ID); tt.name != "a root" && (whole || err != nil) {
						t.Errorf("the file itself is kept whole: %v", err)
					}
					r.builds(t, "repair")
				})
			})
		}
	}
}

// storedWhole reports whether h's bytes are stored: a row whose file is lost is not that.
func storedWhole(st reassemble.Store, h reassemble.Hash) (bool, error) {
	if bc, ok := st.(reassemble.BlobChecker); ok {
		return bc.StoredBlob(h)
	}
	_, err := st.BlobSize(h)
	if errors.Is(err, reassemble.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func mustIngest(t *testing.T, a *reassemble.Archive, b []byte) reassemble.Hash {
	t.Helper()
	d, err := a.Ingest(context.Background(), bytes.NewReader(b), reassemble.Hint{})
	if err != nil {
		t.Fatal(err)
	}
	return d.ID
}

// TestReadsBesidePasses reads and verifies a ring over and over while every pass runs over it,
// in an archive of its own: whatever they replace under a read, it goes on.
func TestReadsBesidePasses(t *testing.T) {
	ctx := context.Background()
	for run := range 4 {
		t.Run(fmt.Sprint(run), func(t *testing.T) {
			eachStore(t, func(t *testing.T, st reassemble.Store) {
				r := newRing(t, st, 4)
				a, reader := newArchive(t, st, Registry()), newArchive(t, st, Registry())
				var g errgroup.Group
				over := make(chan struct{})
				g.Go(func() error {
					defer close(over)
					for name, pass := range map[string]func() error{
						"rescan": func() error { _, err := a.Rescan(ctx); return err },
						"prove":  func() error { _, err := a.Prove(ctx); return err },
						"pack":   func() error { _, err := a.Pack(ctx); return err },
						"redo":   func() error { _, err := a.Redo(ctx, "tar"); return err },
						"gc": func() error {
							_, err := a.GC(ctx, reassemble.GCOptions{PruneRecipes: true, PruneSuperseded: true})
							return err
						},
					} { // in any order
						if err := pass(); err != nil {
							return fmt.Errorf("%s: %w", name, err)
						}
					}
					return nil
				})
				files := slices.Concat(r.image, r.root)
				var hs []reassemble.Hash
				for _, f := range files {
					hs = append(hs, ref(f.data).Ref.ID)
				}
				ended := func() bool {
					select {
					case <-over:
						return true
					default:
						return false
					}
				}
				g.Go(func() error {
					for !ended() {
						if err := reader.VerifyAll(ctx, hs, false, 4, func(h reassemble.Hash, err error) {
							if err != nil {
								t.Errorf("verify %s: %v", h, err)
							}
						}); err != nil {
							return err
						}
					}
					return nil
				})
				for i, f := range files {
					g.Go(func() error {
						for !ended() {
							var b bytes.Buffer
							err := reader.Build(ctx, hs[i], &b)
							if err != nil || !bytes.Equal(b.Bytes(), f.data) {
								return fmt.Errorf("build %s: %w", f.name, err)
							}
							rc, err := reader.OpenRange(ctx, hs[i], 1000, 100<<10)
							if err != nil {
								return fmt.Errorf("range of %s: %w", f.name, err)
							}
							got, err := io.ReadAll(rc)
							rc.Close()
							if err != nil || !bytes.Equal(got, f.data[1000:1000+(100<<10)]) {
								return fmt.Errorf("range of %s: %w", f.name, err)
							}
						}
						return nil
					})
				}
				if err := g.Wait(); err != nil {
					t.Error(err)
				}
			})
		})
	}
}

// flickering does not find a blob the next times times it is opened, though it has it, as if
// it had been lost and another object of the rescan had brought it back since.
type flickering struct {
	reassemble.Store
	times atomic.Int32
}

func (s *flickering) OpenBlob(h reassemble.Hash) (reassemble.Blob, error) {
	if s.times.Add(-1) >= 0 {
		return nil, fmt.Errorf("%w: blob %s", reassemble.ErrNotFound, h)
	}
	return s.Store.OpenBlob(h)
}

// TestRescanBroughtBack: a rescan reads again an object that builds after all.
func TestRescanBroughtBack(t *testing.T) {
	ctx := context.Background()
	for name, analyzer := range map[string]reassemble.Analyzer{
		"a blob": nil, "a decomposed object": newerTar{},
	} {
		t.Run(name, func(t *testing.T) {
			st := &flickering{Store: memstore.New()}
			pkg := tarred(t, file{"x", []byte("x")})
			first, reg := reassemble.NewRegistry(), Registry()
			if analyzer != nil {
				first = Registry()
				if err := reg.RegisterAnalyzer(analyzer, 1000); err != nil {
					t.Fatal(err)
				}
			}
			a := reassemble.New(st, first)
			defer a.Close()
			if err := st.SetRef("pkg", mustIngest(t, a, pkg)); err != nil {
				t.Fatal(err)
			}
			b := reassemble.New(st, reg, reassemble.WithConcurrency(1))
			defer b.Close()
			st.times.Store(1)
			rep, err := b.Rescan(ctx)
			if err != nil || rep.Decomposed+rep.Revised != 1 || len(rep.Unbuildable) > 0 || st.times.Load() >= 0 {
				t.Errorf("%+v, %v", rep, err)
			}
		})
	}
}

// TestRescanAtOnce: a rescan leaves the same store however many objects it opens at once,
// with the aliases and proofs of all it stores, and no work of its own behind.
func TestRescanAtOnce(t *testing.T) {
	ctx := context.Background()
	old := reassemble.NewRegistry()
	for _, op := range Ops() {
		old.RegisterOp(op)
	}
	var files [][]byte
	for seed := range uint64(6) {
		files = append(files, makeGzip(makeTar(corpus(seed))), makeZip(corpus(seed+10), zip.Deflate), makeTar(corpus(seed+20)), corpus(seed + 30)[1].data)
	}
	files = append(files, sysGzip(t, largeText(1, 4<<20))) // slower than the rest together
	var want []string
	for _, jobs := range []int{1, 2, 8} {
		t.Run(fmt.Sprint(jobs), func(t *testing.T) {
			eachStore(t, func(t *testing.T, st reassemble.Store) {
				if err := st.SetOptionalAliasKinds(nil); err != nil { // given up as a group's own work ends
					t.Fatal(err)
				}
				first := newArchive(t, st, old, reassemble.WithIngestAliases(true))
				for _, f := range files {
					mustIngest(t, first, f)
				}
				a := newArchive(t, st, Registry(), reassemble.WithConcurrency(jobs), reassemble.WithIngestAliases(true), reassemble.WithIngestProofs(true), reassemble.WithProofHold(1<<30))
				if rep, err := a.Rescan(ctx); err != nil || rep.Decomposed != 19 {
					t.Fatalf("%+v, %v", rep, err)
				}
				if ts := a.Tasks(); len(ts) > 0 {
					t.Errorf("still running: %+v", ts)
				}
				if ns, err := st.Note("provisional"); err != nil || len(ns) > 0 {
					t.Errorf("unproven: %v, %v", ns, err)
				}
				var got []string
				if err := st.Blobs(func(h reassemble.Hash, _ int64) error {
					got = append(got, "blob "+h.String())
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if err := st.AllRecipes(func(r *reassemble.Recipe) error {
					id, err := r.ID()
					got = append(got, "recipe "+id.String())
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if rep, err := a.Aliases(ctx); err != nil || rep.Objects+rep.Failed > 0 {
					t.Errorf("aliases left to take: %+v, %v", rep, err)
				}
				slices.Sort(got)
				if want == nil {
					want = got
				} else if !slices.Equal(got, want) {
					t.Errorf("%d blobs and recipes, unlike the %d of the first", len(got), len(want))
				}
				t.Logf("%d blobs and recipes", len(got))
			})
		})
	}
}

// TestChangedInPlace changes a byte of a member however it is stored: verifying its package
// moves it to trash, it alone, and an ingest of it brings both back.
func TestChangedInPlace(t *testing.T) {
	ctx := context.Background()
	random := func(n int) []byte {
		b := make([]byte, n)
		rand.New(rand.NewSource(8)).Read(b)
		return b
	}
	text := func(n int) []byte { return bytes.Repeat([]byte("some text "), n/10) }
	for _, tt := range []struct {
		name   string
		member []byte
		file   bool // else a row
		zstd   bool
		at     float64 // how far into what is stored
	}{
		{"file", random(200 << 10), true, false, 0.5},
		{"compressed file, its start", text(300 << 10), true, true, 0},
		{"compressed file, its middle", text(300 << 10), true, true, 0.5},
		{"compressed file, its end", text(300 << 10), true, true, 1},
		{"row", random(1000), false, false, 0.5},
		{"compressed row, its start", text(20 << 10), false, true, 0},
		{"compressed row, its middle", text(20 << 10), false, true, 0.5},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			st, err := fsstore.Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			pkg := tarred(t, file{"m", tt.member}, file{"other", []byte("other")})
			id := mustIngest(t, newArchive(t, st, Registry()), pkg)
			if err := st.SetRef("pkg", id); err != nil {
				t.Fatal(err)
			}
			m := ref(tt.member).Ref.ID
			p, _, err := st.BlobFile(m)
			if err != nil || (p != "") != tt.file {
				t.Fatalf("in file %q, %v; want one %v", p, err, tt.file)
			}
			flip := func(b []byte) []byte {
				b[int(tt.at*float64(len(b)-1))] ^= 0xff
				return b
			}
			if tt.file {
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				if err := errors.Join(os.Chmod(p, 0o644), os.WriteFile(p, flip(b), 0o644)); err != nil {
					t.Fatal(err)
				}
			} else {
				db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "store.db")+"?_pragma=busy_timeout(60000)")
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				var b []byte
				var z bool
				if err := db.QueryRow(`SELECT data, zstd FROM blobs WHERE id = ?`, m[:]).Scan(&b, &z); err != nil || z != tt.zstd {
					t.Fatalf("compressed %v, %v; want %v", z, err, tt.zstd)
				}
				if _, err := db.Exec(`UPDATE blobs SET data = ? WHERE id = ?`, flip(b), m[:]); err != nil {
					t.Fatal(err)
				}
			}
			a := newArchive(t, st, Registry())
			if _, err := a.Verify(ctx, id, false); err == nil || !strings.Contains(err.Error(), "moved to trash: "+m.String()) {
				t.Errorf("verify: %v; want the member named", err)
			}
			var trash []string
			if err := st.Trash(ctx, func(x reassemble.Trashed) error {
				if x.Why == "damaged" {
					trash = append(trash, x.Object.String())
				}
				return nil
			}); err != nil || !slices.Equal(trash, []string{m.String()}) {
				t.Errorf("damaged in trash: %q, %v; want the member alone", trash, err)
			}
			if rep, err := a.Unbuildable(ctx); err != nil || len(rep.Refs) != 1 {
				t.Errorf("unbuildable: %+v, %v; want the package", rep, err)
			}
			mustIngest(t, a, tt.member)
			if _, err := a.Verify(ctx, id, false); err != nil {
				t.Errorf("after an ingest of the member: %v", err)
			}
		})
	}
}
