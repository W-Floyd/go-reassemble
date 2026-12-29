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
	big := make([]byte, 4<<20+100<<10) // 17 range-table groups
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

			t.Run("OpenFile", func(t *testing.T) {
				h, err := st.Ref("pkg/1/app/bin/tool")
				if err != nil {
					t.Fatal(err)
				}
				f, err := a.OpenFile(ctx, h, "x/tool")
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				if fi, err := f.Stat(); err != nil || fi.Name() != "tool" || fi.Size() != int64(len(big)) {
					t.Errorf("stat %v: %v", fi, err)
				}
				if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, big) {
					t.Errorf("read %d bytes, want %d: %v", len(got), len(big), err)
				}
				if _, err := a.OpenFile(ctx, reassemble.Hash{1}, "gone"); !errors.Is(err, reassemble.ErrNotFound) {
					t.Errorf("an object not there: %v", err)
				}
			})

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

			t.Run("in order", func(t *testing.T) {
				size := int64(len(big))
				// each returns the bytes it read and the slice of big they should be
				for _, tt := range []struct {
					name     string
					read     func(f fs.File) (got, want []byte, err error)
					maxOpens int64
				}{
					{"Read 32 KiB at a time", func(f fs.File) ([]byte, []byte, error) {
						got, err := readBy(f, 32<<10)
						return got, big, err
					}, 5},
					{"ReadAt at increasing offsets", func(f fs.File) ([]byte, []byte, error) {
						var got []byte
						p := make([]byte, 100<<10)
						for off := int64(0); off < size; off += int64(len(p)) {
							n, err := f.(io.ReaderAt).ReadAt(p, off)
							got = append(got, p[:n]...)
							if err != nil && err != io.EOF {
								return got, nil, err
							}
						}
						return got, big, nil
					}, 5},
					{"Read, seek back, Read", func(f fs.File) ([]byte, []byte, error) {
						if _, err := readBy(io.LimitReader(f, 2<<20), 32<<10); err != nil {
							return nil, nil, err
						}
						if _, err := f.(io.Seeker).Seek(100, io.SeekStart); err != nil {
							return nil, nil, err
						}
						got, err := readBy(f, 32<<10)
						return got, big[100:], err
					}, 9},
					{"1 MiB ReadAt from the middle", func(f fs.File) ([]byte, []byte, error) {
						p := make([]byte, 1<<20)
						n, err := f.(io.ReaderAt).ReadAt(p, size/2)
						return p[:n], big[size/2 : size/2+1<<20], err
					}, 5}, // a group each, as before streaming
				} {
					f, err := rfs.Open("app/bin/tool")
					if err != nil {
						t.Fatal(err)
					}
					before := reassemble.RefFSOpens(rfs)
					got, w, err := tt.read(f)
					f.Close()
					if err != nil || !bytes.Equal(got, w) {
						t.Errorf("%s: %v, equal %v", tt.name, err, bytes.Equal(got, w))
					}
					if n := reassemble.RefFSOpens(rfs) - before; n > tt.maxOpens {
						t.Errorf("%s: %d ranges opened, want at most %d", tt.name, n, tt.maxOpens)
					}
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

// TestRefNames: any clean relative path of UTF-8 without control characters is a ref, in
// every store; anything else is refused, and stays out of the store.
func TestRefNames(t *testing.T) {
	tests := []struct {
		name string
		ok   bool
	}{
		{"pkg/genesis/CA/2014_G80_9_2_in_touch_CAN/DH.CAN.SOP.xx.031/.lge.upgrade.xml", true},
		{"pkg/genesis/CA/2014_16_G80_8_in_touch_CAN/ST.DH.CAN.E543.250408/Data/Common/Font/30_CubeB_forAndroid(2.3).ttf", true},
		{"pkg/a b/with space", true},
		{"pkg/日本語/é.txt", true},
		{"a..b", true},
		{"a/..b/c..", true},
		{"-leading-dash", true},
		{"../x", false},
		{"a/../b", false},
		{"/x", false},
		{"x/", false},
		{"a//b", false},
		{".", false},
		{"a/./b", false},
		{"", false},
		{"a\x00b", false},
		{"a\nb", false},
		{"a\x7fb", false},
		{"a\xffb", false},
	}
	for _, mk := range []struct {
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
	} {
		t.Run(mk.name, func(t *testing.T) {
			st := mk.open(t)
			h := reassemble.Hash{1}
			for _, tt := range tests {
				err := st.SetRef(tt.name, h)
				if (err == nil) != tt.ok {
					t.Errorf("SetRef(%q): %v, want ok=%v", tt.name, err, tt.ok)
				}
				if tt.ok {
					if got, err := st.Ref(tt.name); err != nil || got != h {
						t.Errorf("Ref(%q): %v, %v", tt.name, got, err)
					}
				}
			}
			refs, _ := st.Refs()
			n := 0
			for _, tt := range tests {
				if tt.ok {
					n++
				}
			}
			if len(refs) != n {
				t.Errorf("%d refs stored, want %d", len(refs), n)
			}
		})
	}
}

// readBy reads r to its end n bytes at a time, as http.ServeContent and io.Copy do.
func readBy(r io.Reader, n int) ([]byte, error) {
	var got []byte
	p := make([]byte, n)
	for {
		m, err := r.Read(p)
		got = append(got, p[:m]...)
		if err == io.EOF {
			return got, nil
		}
		if err != nil {
			return got, err
		}
	}
}
