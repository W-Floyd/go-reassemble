package builtin

import (
	"bytes"
	"context"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// Ranges of containers in containers, each planned from nothing, are what a full build gives.
func TestNestedRanges(t *testing.T) {
	var fs []file
	for i := range 60 {
		fs = append(fs, file{string(rune('a'+i%26)) + string(rune('a'+i/26)), text(uint64(i+1), 20<<10)})
	}
	for _, tt := range []struct {
		name string
		data func(t *testing.T) []byte
	}{
		{"a tar in a gzip", func(t *testing.T) []byte { return zlibGzipped(t, makeTar(fs)) }},
		{"an ext4 image in a zip", func(t *testing.T) []byte {
			if mke2fs() == "" {
				t.Skip("no mke2fs")
			}
			return infoZip(t, []file{{"fs.img", makeExt4(t, fs, "8M", "-t", "ext4")}, {"b", text(99, 1000)}}, "", false, false)
		}},
		{"a tar in a tar", func(*testing.T) []byte { return makeTar([]file{{"in.tar", makeTar(fs)}, {"b", text(99, 1000)}}) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := tt.data(t)
			st, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			d, err := newArchive(t, st, Registry()).Ingest(context.Background(), bytes.NewReader(data), reassemble.Hint{Path: "x"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.BlobSize(d.ID); err == nil {
				t.Fatal("stored whole")
			}
			var members []reassemble.Hash
			if err := st.AllRecipes(func(r *reassemble.Recipe) error {
				members = append(members, r.Target.ID)
				return nil
			}); err != nil || len(members) < 3 && tt.name != "a tar in a tar" {
				t.Fatalf("%d recipes, %v", len(members), err)
			}
			a := newArchive(t, st, Registry())
			for _, h := range members {
				var whole bytes.Buffer
				if err := a.Build(context.Background(), h, &whole); err != nil {
					t.Fatal(err)
				}
				optest.RandomRanges(t, newArchive(t, st, Registry()), h, whole.Bytes(), 1, 6)
			}
		})
	}
}
