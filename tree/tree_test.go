package tree_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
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
