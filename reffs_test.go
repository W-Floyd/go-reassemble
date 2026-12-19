package reassemble_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"testing/fstest"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func TestRefFS(t *testing.T) {
	stores := []struct {
		name string
		open func(t *testing.T) reassemble.Store
	}{
		{"mem", func(*testing.T) reassemble.Store { return memstore.New() }},
		{"fs", func(t *testing.T) reassemble.Store {
			st, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			return st
		}},
	}
	rng := rand.New(rand.NewPCG(1, 2))
	big := make([]byte, 700<<10) // three range-table groups
	for i := range big {
		big[i] = byte(rng.IntN(256))
	}
	refs := []struct {
		name string
		data []byte
	}{
		{"pkg/1/app/bin/tool", big},
		{"pkg/1/app/readme", []byte("hello")},
		{"pkg/1/top", []byte("top level")},
		{"pkg/1/empty", nil},
		{"pkg/1/a", []byte("file a, shadowed by the directory")},
		{"pkg/1/a/b", []byte("b under a")},
		{"pkg/1/c/d", []byte("d under c")},
		{"pkg/1/c", []byte("file c, sorted after c/d's dir is made")},
		{"pkg/10/other", []byte("a sibling prefix")},
		{"pkg/1.5/dot", []byte("also not under pkg/1/")},
		{"pkg", []byte("above the prefix")},
	}
	ctx := context.Background()
	for _, sto := range stores {
		t.Run(sto.name, func(t *testing.T) {
			st := sto.open(t)
			a := newArchive(t, st, reassemble.NewRegistry())
			want := map[string][]byte{}
			for _, r := range refs {
				d, err := a.Ingest(ctx, bytes.NewReader(r.data), reassemble.Hint{})
				if err != nil {
					t.Fatal(err)
				}
				if err := st.SetRef(r.name, d.ID); err != nil {
					t.Fatal(err)
				}
				want[r.name] = r.data
			}

			t.Run("prefix", func(t *testing.T) {
				for _, tt := range []struct {
					prefix string
					names  []string
				}{
					{"pkg/1/", []string{"pkg/1/a", "pkg/1/a/b", "pkg/1/app/bin/tool", "pkg/1/app/readme", "pkg/1/c", "pkg/1/c/d", "pkg/1/empty", "pkg/1/top"}},
					{"pkg/1", []string{"pkg/1.5/dot", "pkg/1/a", "pkg/1/a/b", "pkg/1/app/bin/tool", "pkg/1/app/readme", "pkg/1/c", "pkg/1/c/d", "pkg/1/empty", "pkg/1/top", "pkg/10/other"}},
					{"pkg/2/", nil},
					{"pkg/1/a/b", []string{"pkg/1/a/b"}},
					{"", slices.Sorted(func(y func(string) bool) {
						for n := range want {
							if !y(n) {
								return
							}
						}
					})},
				} {
					got, err := st.RefsWithPrefix(tt.prefix)
					if err != nil {
						t.Fatal(err)
					}
					if g := slices.Sorted(func(y func(string) bool) {
						for n := range got {
							if !y(n) {
								return
							}
						}
					}); !slices.Equal(g, tt.names) && (len(g) > 0 || len(tt.names) > 0) {
						t.Errorf("prefix %q: %v, want %v", tt.prefix, g, tt.names)
					}
				}
			})

			rfs, err := a.RefFS(ctx, "pkg/1")
			if err != nil {
				t.Fatal(err)
			}
			if got, w := rfs.Shadowed(), []string{"pkg/1/a", "pkg/1/c"}; !slices.Equal(got, w) {
				t.Errorf("shadowed %v, want %v", got, w)
			}
			files := []string{"app/bin/tool", "app/readme", "top", "empty", "a/b", "c/d"}
			if err := fstest.TestFS(rfs, files...); err != nil {
				t.Fatal(err)
			}

			t.Run("hash", func(t *testing.T) {
				for _, f := range files {
					h, err := rfs.HashOf(f)
					if err != nil {
						t.Fatal(err)
					}
					fi, _ := rfs.Stat(f)
					if fi.Sys() != any(h) {
						t.Errorf("%s: Sys %v, HashOf %v", f, fi.Sys(), h)
					}
					if fi.Size() != int64(len(want["pkg/1/"+f])) {
						t.Errorf("%s: size %d", f, fi.Size())
					}
				}
				if _, err := rfs.HashOf("a"); err == nil {
					t.Error("HashOf a directory: no error")
				}
			})

			t.Run("readat", func(t *testing.T) {
				f, err := rfs.Open("app/bin/tool")
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				ra := f.(io.ReaderAt)
				size := int64(len(big))
				type rd struct{ off, n int64 }
				rds := []rd{{0, 1}, {size - 1, 1}, {size - 1, 10}, {size, 1}, {size + 5, 1}, {0, size},
					{256<<10 - 3, 6}, {512<<10 - 1, 2}, {200 << 10, 400 << 10}}
				for range 40 {
					off := rng.Int64N(size)
					rds = append(rds, rd{off, 1 + rng.Int64N(300<<10)})
				}
				var wg sync.WaitGroup
				for _, r := range rds {
					wg.Add(1)
					go func() {
						defer wg.Done()
						p := make([]byte, r.n)
						n, err := ra.ReadAt(p, r.off)
						end := min(r.off+r.n, size)
						exp := []byte(nil)
						if r.off < size {
							exp = big[r.off:end]
						}
						if !bytes.Equal(p[:n], exp) {
							t.Errorf("ReadAt(%d, %d): wrong bytes (%d)", r.n, r.off, n)
						}
						if wantEOF := r.off+r.n > size; wantEOF != (err == io.EOF) || (!wantEOF && err != nil) {
							t.Errorf("ReadAt(%d, %d): err %v, eof wanted %v", r.n, r.off, err, wantEOF)
						}
					}()
				}
				wg.Wait()
				if _, err := ra.ReadAt(make([]byte, 1), -1); err == nil {
					t.Error("negative offset: no error")
				}
				var b bytes.Buffer
				if _, err := io.Copy(&b, f); err != nil || !bytes.Equal(b.Bytes(), big) {
					t.Errorf("Read to end: %v, equal %v", err, bytes.Equal(b.Bytes(), big))
				}
			})

			t.Run("whole", func(t *testing.T) {
				for _, r := range refs {
					if r.name == "pkg/1/tool" {
						continue
					}
					d, _ := st.Ref(r.name)
					var b bytes.Buffer
					if err := a.Build(ctx, d, &b); err != nil || !bytes.Equal(b.Bytes(), r.data) {
						t.Fatalf("Build %s: %v", r.name, err)
					}
				}
				if _, err := fs.ReadFile(rfs, "top"); err != nil {
					t.Fatal(err)
				}
				if _, err := fs.ReadFile(rfs, "a"); err == nil {
					t.Error("reading directory a succeeded")
				}
			})

			t.Run("snapshot", func(t *testing.T) {
				d, _ := a.Ingest(ctx, bytes.NewReader([]byte("late")), reassemble.Hint{})
				if err := st.SetRef("pkg/1/late", d.ID); err != nil {
					t.Fatal(err)
				}
				if _, err := rfs.Stat("late"); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("late ref visible in a snapshot: %v", err)
				}
			})
		})
	}
}
