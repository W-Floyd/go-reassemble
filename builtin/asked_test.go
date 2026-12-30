package builtin

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"sync/atomic"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	zipana "github.com/W-Floyd/go-reassemble/analyze/zip"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// askedZip counts what is asked of parts.
type askedZip struct {
	zipana.Analyzer
	n *atomic.Int64
}

func (z askedZip) Whole(r io.ReaderAt, size int64) bool {
	z.n.Add(1)
	return z.Analyzer.Whole(r, size)
}

func (z askedZip) LastOf(r io.ReaderAt, size int64) int {
	z.n.Add(1)
	return z.Analyzer.LastOf(r, size)
}

func (z askedZip) CheckParts(r io.ReaderAt, sizes []int64) (func(io.Reader) error, error) {
	z.n.Add(1)
	return z.Analyzer.CheckParts(r, sizes)
}

// TestPartsAskedOnce: a search for split files asks nothing the archive has asked before, of sets
// joined or not, but of a part that is new.
func TestPartsAskedOnce(t *testing.T) {
	z := cut(makeZip(corpus(1), zip.Deflate), 30_000)
	split := splitZip([]file{{"a", rnd(314, 50_000)}}, splitOpts{stored: true}, every(20_000))
	for _, tt := range []struct {
		name     string
		in, more []file
		joined   [2]int // of in, and once more is there too
	}{
		{"cut", []file{{"x.001", z[0]}, {"x.002", z[1]}}, []file{{"x.003", z[2]}}, [2]int{0, 1}},
		{"split", []file{{"x.z01", split[0]}, {"x.zip", split[2]}}, []file{{"x.z02", split[1]}}, [2]int{0, 1}},
		{"both joined", []file{{"x.001", z[0]}, {"x.002", z[1]}, {"x.003", z[2]}, {"y.z01", split[0]}, {"y.z02", split[1]}, {"y.zip", split[2]}}, nil, [2]int{2, 0}},
		{"not parts", []file{{"x.001", []byte("PK\x03\x04 no zip")}, {"x.002", []byte("text")}}, nil, [2]int{0, 0}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			reg := reassemble.NewRegistry()
			for _, op := range Ops() {
				if err := reg.RegisterOp(op); err != nil {
					t.Fatal(err)
				}
			}
			var n atomic.Int64
			if err := reg.RegisterAnalyzer(askedZip{n: &n}, 0); err != nil {
				t.Fatal(err)
			}
			a := newArchive(t, memstore.New(), reg, reassemble.WithLog(t.Logf))
			for i, fs := range [][]file{tt.in, tt.more} {
				for _, f := range fs {
					if _, err := a.Ingest(ctx, bytes.NewReader(f.data), reassemble.Hint{Path: f.name}); err != nil {
						t.Fatal(err)
					}
				}
				n.Store(0)
				if rep, err := a.JoinParts(ctx); err != nil || rep.Joined != tt.joined[i] {
					t.Fatalf("%+v, %v; want %d joined", rep, err, tt.joined[i])
				}
				if asked := n.Swap(0) > 0; asked != (len(fs) > 0) {
					t.Errorf("round %d: asked: %v", i, asked)
				}
				if rep, err := a.JoinParts(ctx); err != nil || rep.Joined != 0 {
					t.Fatalf("again: %+v, %v; want none joined", rep, err)
				}
				if got := n.Load(); got != 0 {
					t.Errorf("round %d: asked %d times again", i, got)
				}
			}
		})
	}
}
