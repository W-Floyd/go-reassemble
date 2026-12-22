//go:build !cgo

package deflate_test

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"fmt"
	"os"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// Without cgo, a stream under RankflateFrom stays opaque, its container still opened, and a
// rescan takes it once the threshold is lowered.
func TestRankflateOnly(t *testing.T) {
	var text bytes.Buffer
	for i := range 20000 {
		fmt.Fprintf(&text, "line %d of some plain text\n", i)
	}
	var gz, z bytes.Buffer
	gw, zw := gzip.NewWriter(&gz), zlib.NewWriter(&z)
	gw.Write(text.Bytes())
	zw.Write(text.Bytes())
	gw.Close()
	zw.Close()
	for _, tt := range []struct {
		name     string
		data     []byte
		analyzer string
	}{{"x.gz", gz.Bytes(), "gzip@1"}, {"x.z", z.Bytes(), "zlib-stream@1"}} {
		t.Run(tt.name, func(t *testing.T) {
			defer deflate.SetRankflate(deflate.RankflateFrom, 64<<10)()
			ctx := context.Background()
			st := memstore.New()
			a := newArchive(t, st, registry())
			d, err := a.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: tt.name})
			if err != nil {
				t.Fatal(err)
			}
			analyzers := func() []string {
				var out []string
				if err := st.AllRecipes(func(r *reassemble.Recipe) error {
					out = append(out, r.Meta.Analyzer+" "+r.Op)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				slices.Sort(out)
				return out
			}
			if got, want := analyzers(), []string{tt.analyzer + " splice@1"}; !slices.Equal(got, want) {
				t.Errorf("under the threshold: %q, want %q", got, want)
			}
			if rep, err := a.Rescan(ctx); err != nil || rep.Tried != 0 {
				t.Errorf("rescan as it was: %+v, %v, want nothing tried", rep, err)
			}
			deflate.RankflateFrom = 1
			if _, err := a.Rescan(ctx); err != nil {
				t.Fatal(err)
			}
			if got, want := analyzers(), []string{"deflate@1 rankflate@1", tt.analyzer + " splice@1"}; !slices.Equal(got, want) {
				t.Errorf("lowered: %q, want %q", got, want)
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Errorf("rebuild: %v", err)
			}
		})
	}
}

// TestWriteStore ingests, for TestRescanOfNoCgo, $REASSEMBLE_TEST_IN into a store made at
// $REASSEMBLE_TEST_STORE.
func TestWriteStore(t *testing.T) {
	in, dir := os.Getenv("REASSEMBLE_TEST_IN"), os.Getenv("REASSEMBLE_TEST_STORE")
	if dir == "" {
		t.Skip("run by TestRescanOfNoCgo")
	}
	f, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := fsstore.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	d, err := newArchive(t, st, registry()).Ingest(context.Background(), f, reassemble.Hint{Path: "x.gz"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetRef("x", d.ID); err != nil {
		t.Fatal(err)
	}
}
