package gzip_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	gz "github.com/W-Floyd/go-reassemble/analyze/gzip"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// With the stream guessed (as for a large gzip), every member's plain text is still found
// whether the guess holds or not, and the file rebuilds; rapidgzip confirms a guess that
// holds, and one that does not falls to the scan.
func TestGuessedStream(t *testing.T) {
	defer gz.SetSpeculateAbove(0)()
	text := func(seed int) []byte {
		var b bytes.Buffer
		for i := range 5000 {
			fmt.Fprintf(&b, "member %d line %d\n", seed, i)
		}
		return b.Bytes()
	}
	member := func(b []byte) []byte {
		var out bytes.Buffer
		w := gzip.NewWriter(&out)
		w.Write(b)
		w.Close()
		return out.Bytes()
	}
	for _, tt := range []struct {
		name  string
		data  []byte
		plain [][]byte
		held  bool // rapidgzip confirms the guess
	}{
		{"one member: guessed right", member(text(1)), [][]byte{text(1)}, true},
		{"two members", append(member(text(1)), member(text(2))...), [][]byte{text(1), text(2)}, false},
		{"padded with zeros", append(member(text(1)), make([]byte, 512)...), [][]byte{text(1)}, false},
		{"padded with a zero", append(member(text(1)), 0), [][]byte{text(1)}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			held := gz.GuessesHeld()
			st := memstore.New()
			a := reassemble.New(st, builtin.Registry(), reassemble.WithLog(t.Logf))
			ctx := context.Background()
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
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Fatalf("rebuild: %v", err)
			}
			if got := gz.GuessesHeld() - held; got != map[bool]int64{true: 1}[tt.held] {
				t.Errorf("rapidgzip confirmed %d guesses", got)
			}
		})
	}
}
