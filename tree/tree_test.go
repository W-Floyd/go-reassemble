package tree_test

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/tree"
)

// TestSync lays refs out on disk at their names, whatever characters a name has, and keeps
// out of the tree what would leave it or overwrite its manifest.
func TestSync(t *testing.T) {
	tests := []struct {
		ref   string
		path  string // where it lands, "" if it is left out
		clash int
	}{
		{"pkg/x/.lge.upgrade.xml", "pkg/x/.lge.upgrade.xml", 0},
		{"pkg/x/Font/30_CubeB_forAndroid(2.3).ttf", "pkg/x/Font/30_CubeB_forAndroid(2.3).ttf", 0},
		{"pkg/x/with space/é.txt", "pkg/x/with space/é.txt", 0},
		{"pkg/x/a..b", "pkg/x/a..b", 0},
		{tree.Manifest, "", 1},
		{tree.Manifest + "-wal", "", 1},
	}
	dir := t.TempDir()
	st, err := fsstore.Init(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := reassemble.New(st, reassemble.NewRegistry())
	defer a.Close()
	for _, tt := range tests {
		d, err := a.Ingest(context.Background(), strings.NewReader("data of "+tt.ref), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetRef(tt.ref, d.ID); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "tree#1")
	var log bytes.Buffer
	var rep tree.Report
	// Several at once take turns, and the last leaves the tree as one alone would.
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			w, r := io.Discard, new(tree.Report)
			if i == 0 {
				w, r = &log, &rep
			}
			var err error
			if *r, err = tree.Sync(context.Background(), st, a, out, tree.Full, w); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	clashes := 0
	for _, tt := range tests {
		clashes += tt.clash
		if tt.path == "" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(tt.path)))
		if err != nil || string(b) != "data of "+tt.ref {
			t.Errorf("%s: %q, %v", tt.path, b, err)
		}
	}
	if rep.Clashes != clashes {
		t.Errorf("%d clashes, want %d: %s", rep.Clashes, clashes, log.String())
	}
	if _, err := os.Stat(filepath.Join(out, tree.Manifest)); err != nil {
		t.Errorf("manifest: %v", err)
	}
}

// A file is written beside whatever refs are named: none is a link to a store blob that the
// write goes through. What an interrupted sync was writing goes.
func TestWriteBeside(t *testing.T) {
	dir := t.TempDir()
	st, err := fsstore.Init(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := reassemble.New(st, reassemble.NewRegistry())
	defer a.Close()
	ctx := context.Background()
	out := filepath.Join(dir, "tree")
	big := make([]byte, 200<<10) // a file of the store, stored raw
	rand.NewChaCha8([32]byte{1}).Read(big)
	left := filepath.Join(out, tree.Manifest+".part-1")
	var linked reassemble.Hash
	files := []struct{ ref, data string }{{"dl/film.part", string(big)}, {"dl/film", "small"}}
	for i, f := range files {
		d, err := a.Ingest(ctx, strings.NewReader(f.data), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetRef(f.ref, d.ID); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			linked = d.ID
		} else if err := os.WriteFile(left, []byte("cut"), 0o444); err != nil {
			t.Fatal(err)
		}
		rep, err := tree.Sync(ctx, st, a, out, tree.Refs, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 && rep.Linked != 1 {
			t.Fatalf("%s is no link to the store: %+v", f.ref, rep)
		}
	}
	for _, f := range files {
		if b, err := os.ReadFile(filepath.Join(out, f.ref)); err != nil || string(b) != f.data {
			t.Errorf("%s: %d bytes, %v, want %d", f.ref, len(b), err, len(f.data))
		}
	}
	if _, err := a.Verify(ctx, linked, false); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Errorf("%s left: %v", left, err)
	}
}

// A container's empty files are files of the tree, stored or deflated, and stay through a
// check of storage, as does a container of nothing else.
func TestEmptyFiles(t *testing.T) {
	zipOf := func(files map[string]string) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		for n, data := range files {
			h := &zip.FileHeader{Name: n}
			if strings.HasSuffix(n, ".z") {
				h.Method = zip.Deflate
			}
			fw, err := w.CreateHeader(h)
			if err != nil {
				t.Fatal(err)
			}
			io.WriteString(fw, data)
		}
		w.Close()
		return b.Bytes()
	}
	refs := map[string]map[string]string{
		"some": {"d/a": "", "d/b.z": "", "full": "full", "full.z": strings.Repeat("full ", 100)},
		"none": {"a": "", "b": ""},
	}
	dir := t.TempDir()
	st, err := fsstore.Init(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := reassemble.New(st, builtin.Registry())
	defer a.Close()
	ctx := context.Background()
	for ref, files := range refs {
		d, err := a.Ingest(ctx, bytes.NewReader(zipOf(files)), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetRef(ref, d.ID); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "tree")
	for _, mode := range []tree.Mode{tree.Refs, tree.Full} {
		if rep, err := tree.Sync(ctx, st, a, out, mode, io.Discard); err != nil || rep.Clashes != 0 {
			t.Fatalf("%+v, %v", rep, err)
		}
		for ref, files := range refs {
			for n, want := range files {
				if b, err := os.ReadFile(filepath.Join(out, ref, filepath.FromSlash(n))); err != nil || string(b) != want {
					t.Errorf("%s/%s: %q, %v, want %q", ref, n, b, err, want)
				}
			}
		}
	}
}

// viewer gives a view of an object that starts "VIEWS", of each name on its first line, and
// leaves it whole.
type viewer struct{}

func (viewer) ID() reassemble.OpID { return reassemble.OpID{Name: "viewer", Version: 1} }
func (viewer) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("VIEWS "))
}
func (viewer) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	b, err := io.ReadAll(io.NewSectionReader(obj, 0, obj.Size()))
	if err != nil {
		return nil, err
	}
	for _, name := range strings.Fields(string(b))[1:] {
		if _, err := emit.View(strings.NewReader("view "+name), reassemble.Hint{Path: name}, reassemble.OpID{}, nil); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

// TestSyncViews lays an object's views beside it, in a container and out of one, and no
// name takes one out of the tree. They go with the object.
func TestSyncViews(t *testing.T) {
	const whole = "VIEWS image part#two ../../../up"
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	f, err := zw.Create("lib/driver")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(f, whole); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	st, err := fsstore.Init(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	reg := builtin.Registry()
	if err := reg.RegisterAnalyzer(viewer{}, 500); err != nil {
		t.Fatal(err)
	}
	a := reassemble.New(st, reg)
	defer a.Close()
	ctx := context.Background()
	for ref, data := range map[string]string{"pkg.zip": z.String(), "driver": whole} {
		d, err := a.Ingest(ctx, strings.NewReader(data), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetRef(ref, d.ID); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "tree")
	check := func(want map[string]string) {
		t.Helper()
		rep, err := tree.Sync(ctx, st, a, out, tree.Full, io.Discard)
		if err != nil || rep.Clashes != 0 {
			t.Fatalf("%v, %v", rep, err)
		}
		got := map[string]string{}
		if err := filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
			if err != nil || e.IsDir() || strings.HasPrefix(p, filepath.Join(dir, "store")) || strings.HasPrefix(e.Name(), tree.Manifest) {
				return err
			}
			b, err := os.ReadFile(p)
			rel, _ := filepath.Rel(out, p)
			got[filepath.ToSlash(rel)] = string(b)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(got, want) {
			t.Errorf("the tree holds %q; want %q", got, want)
		}
	}
	alone := map[string]string{
		"driver": whole, "driver#image": "view image", "driver#two": "view part#two", "driver#up": "view ../../../up",
	}
	both := maps.Clone(alone)
	for p, b := range alone {
		both["pkg.zip/lib/"+p] = b
	}
	check(both)
	if err := st.DeleteRef("pkg.zip"); err != nil {
		t.Fatal(err)
	}
	check(alone)
}
