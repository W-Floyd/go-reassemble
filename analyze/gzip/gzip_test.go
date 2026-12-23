package gzip_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	gz "github.com/W-Floyd/go-reassemble/analyze/gzip"
	"github.com/W-Floyd/go-reassemble/internal/buildtest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// With the stream guessed (as for a large gzip), every member's plain text is still found
// whether the guess holds or not, and the file rebuilds. The deflate analyzer's report of
// where the stream ends confirms or corrects the guess; only a member not guessed, or a
// guess never analyzed (its stream stored already), is decoded again for its length.
func TestGuessedStream(t *testing.T) {
	defer gz.SetSpeculateAbove(0)()
	text := func(seed int) []byte {
		var b bytes.Buffer
		for i := range 5000 {
			fmt.Fprintf(&b, "member %d line %d\n", seed, i)
		}
		return b.Bytes()
	}
	named := func(b []byte, name string) []byte {
		var out bytes.Buffer
		w := gzip.NewWriter(&out)
		w.Name = name
		w.Write(b)
		w.Close()
		return out.Bytes()
	}
	member := func(b []byte) []byte { return named(b, "") }
	for _, tt := range []struct {
		name  string
		pre   []byte // ingested first
		data  []byte
		plain [][]byte
		held  bool  // the guess is confirmed
		scans int64 // streams decoded for their length alone
	}{
		{"one member: guessed right", nil, member(text(1)), [][]byte{text(1)}, true, 0},
		{"two members", nil, append(member(text(1)), member(text(2))...), [][]byte{text(1), text(2)}, false, 1},
		{"padded with zeros", nil, append(member(text(1)), make([]byte, 512)...), [][]byte{text(1)}, false, 0},
		{"padded with a zero", nil, append(member(text(1)), 0), [][]byte{text(1)}, false, 0},
		{"bytes after it", nil, append(member(text(1)), "not a member"...), [][]byte{text(1)}, false, 0},
		{"an empty member", nil, member(nil), [][]byte{nil}, true, 0},
		{"stream stored already", named(text(1), "a"), named(text(1), "b"), [][]byte{text(1)}, true, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			a := newArchive(t, st, registry(), reassemble.WithLog(t.Logf))
			ctx := context.Background()
			if tt.pre != nil {
				if _, err := a.Ingest(ctx, bytes.NewReader(tt.pre), reassemble.Hint{Path: "pre.gz"}); err != nil {
					t.Fatal(err)
				}
			}
			held, scans := gz.GuessesHeld(), gz.Scans()
			d, err := a.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "x.gz"})
			if err != nil {
				t.Fatal(err)
			}
			for i, p := range tt.plain {
				dg := reassemble.NewDigester(reassemble.DefaultHash)
				dg.Write(p)
				if ok, err := a.Exists(dg.Sum().ID); err != nil || !ok {
					t.Errorf("member %d's plain text not stored: %v", i, err)
				}
			}
			if rs, err := st.Recipes(d.ID); err != nil || len(rs) != 1 || rs[0].Meta.Analyzer != "gzip@1" {
				t.Errorf("recipes %+v, %v, want gzip@1's", rs, err)
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Fatalf("rebuild: %v", err)
			}
			if got := gz.GuessesHeld() - held; got != map[bool]int64{true: 1}[tt.held] {
				t.Errorf("%d guesses confirmed", got)
			}
			if got := gz.Scans() - scans; got != tt.scans {
				t.Errorf("%d streams scanned for their length, want %d", got, tt.scans)
			}
		})
	}
}

// newArchive is reassemble.New, closed when tb ends.
func newArchive(tb testing.TB, st reassemble.Store, reg *reassemble.Registry, opts ...reassemble.Option) *reassemble.Archive {
	a := reassemble.New(st, reg, opts...)
	tb.Cleanup(func() { a.Close() })
	buildtest.AtEnd(tb, a)
	return a
}
