package deflate_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// Either path decomposes a gzip into the same plain text and rebuilds it.
func TestAnalyze(t *testing.T) {
	var text bytes.Buffer
	for i := range 20000 {
		fmt.Fprintf(&text, "line %d of some plain text, repeated with a counter\n", i)
	}
	for _, tt := range []struct {
		name       string
		splitAbove int64
		level      int
	}{
		{"stream", 1 << 62, gzip.DefaultCompression},
		{"split", 0, gzip.DefaultCompression},
		{"split, stored blocks", 0, gzip.NoCompression},
		{"split, best", 0, gzip.BestCompression},
	} {
		t.Run(tt.name, func(t *testing.T) {
			defer deflate.SetSplitAbove(tt.splitAbove)()
			var gz bytes.Buffer
			w, _ := gzip.NewWriterLevel(&gz, tt.level)
			w.Write(text.Bytes())
			w.Close()
			st := memstore.New()
			a := reassemble.New(st, builtin.Registry(), reassemble.WithLog(t.Logf))
			ctx := context.Background()
			d, err := a.Ingest(ctx, bytes.NewReader(gz.Bytes()), reassemble.Hint{Path: "x.gz"})
			if err != nil {
				t.Fatal(err)
			}
			dg := reassemble.NewDigester(reassemble.DefaultHash)
			dg.Write(text.Bytes())
			if ok, err := a.Exists(dg.Sum().ID); err != nil || !ok {
				t.Fatalf("plain text not stored: %v", err)
			}
			if _, err := st.BlobSize(d.ID); err == nil {
				t.Error("the gzip is stored whole")
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), gz.Bytes()) {
				t.Fatalf("rebuild: %v", err)
			}
		})
	}
}
