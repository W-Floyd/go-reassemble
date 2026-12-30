package builtin

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"slices"
	"sync/atomic"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/sparse"
	"github.com/W-Floyd/go-reassemble/analyze/tar"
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

// askedSparse has ask called with each part asked where it goes.
type askedSparse struct {
	sparse.Analyzer
	ask func(name string)
}

func (s askedSparse) Overlay(r io.ReaderAt, size int64, name string) (reassemble.Overlay, error) {
	s.ask(name)
	return s.Analyzer.Overlay(r, size, name)
}

// TestOverlaysAskedOnce: a search for split images, by an archive that keeps nothing in memory of the
// last, reads no part of a container read before, and one cut short goes on with the next.
func TestOverlaysAskedOnce(t *testing.T) {
	const mib = 1 << 20
	st := memstore.New()
	var asked, read []string // the second as shown
	var ask func()
	var a *reassemble.Archive
	open := func() {
		reg := reassemble.NewRegistry()
		for _, op := range Ops() {
			if err := reg.RegisterOp(op); err != nil {
				t.Fatal(err)
			}
		}
		for _, an := range []reassemble.Analyzer{tar.Analyzer{}, askedSparse{ask: func(name string) {
			if ask != nil { // not an ingest's, which asks of several at once
				asked = append(asked, name)
				ask()
			}
		}}} {
			if err := reg.RegisterAnalyzer(an, 0); err != nil {
				t.Fatal(err)
			}
		}
		a = newArchive(t, st, reg, reassemble.WithLog(t.Logf), reassemble.WithProgressMin(1), reassemble.WithObserver(func(e reassemble.Event) {
			if s, ok := e.(reassemble.TaskStarted); ok && ask != nil && s.Status.Kind == "read" {
				read = append(read, s.Status.Name)
			}
		}))
	}
	release := func(seed uint64, stem string, order ...int) {
		raw := rnd(seed, 3*mib)
		var fs []file
		for i, n := range order {
			fs = append(fs, file{stem + "_sparsechunk." + string(rune('0'+i)), overlayPart(raw, n*mib, (n+1)*mib)})
		}
		d, err := a.Ingest(context.Background(), bytes.NewReader(makeTar(fs)), reassemble.Hint{Path: "p.tar"})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetRef(d.ID.String(), d.ID); err != nil {
			t.Fatal(err)
		}
	}
	open()
	release(1, "a", 0, 1, 2)
	release(2, "b", 0, 1, 2)
	release(3, "c", 0, 2, 1) // told by its last
	forget := func() {       // as a store from before this was recorded
		if _, err := st.RewriteTried(func(kind, key string) string {
			if kind == "#overlay" {
				return "forgotten"
			}
			return key
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name   string
		before func()
		cutAt  int // the part asked as it is cut short, from 1
		want   []string
	}{
		{name: "read by the ingest"},
		{name: "not recorded, cut short", before: forget, cutAt: 5, want: []string{"a_sparsechunk.0", "a_sparsechunk.1", "a_sparsechunk.2", "b_sparsechunk.0", "b_sparsechunk.1"}},
		{name: "gone on with", want: []string{"b_sparsechunk.0", "b_sparsechunk.1", "b_sparsechunk.2", "c_sparsechunk.0", "c_sparsechunk.1", "c_sparsechunk.2"}},
		{name: "again"},
		{name: "one more release", before: func() { release(4, "a", 0, 1, 2) }},
	} {
		open()
		if tt.before != nil {
			tt.before()
			open()
		}
		asked, read = nil, nil
		ctx, cancel := context.WithCancel(context.Background())
		ask = func() {
			i := slices.IndexFunc(a.Tasks(), func(s reassemble.TaskStatus) bool { return s.Name == "split images" })
			if i < 0 {
				t.Errorf("%s: no task for the search", tt.name)
			} else if s := a.Tasks()[i]; s.Unit != "parts" || s.Done != int64(len(asked)-1) {
				t.Errorf("%s: %d %s done, with %d asked", tt.name, s.Done, s.Unit, len(asked))
			}
			if len(asked) == tt.cutAt {
				cancel()
			}
		}
		rep, err := a.JoinParts(ctx)
		cancel()
		ask = nil
		if (err != nil) != (tt.cutAt > 0) || rep.Joined != 0 {
			t.Errorf("%s: %+v, %v", tt.name, rep, err)
		}
		if !slices.Equal(asked, tt.want) {
			t.Errorf("%s: asked of %q, want %q", tt.name, asked, tt.want)
		}
		if read = slices.Compact(read); !slices.Equal(read, tt.want) {
			t.Errorf("%s: shown reading %q, want %q", tt.name, read, tt.want)
		}
	}
}
