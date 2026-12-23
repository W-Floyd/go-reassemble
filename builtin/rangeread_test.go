package builtin

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"reflect"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/internal/buildtest"
	izlib "github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// zlibGzipped is b gzipped as the gzip CLI does it: zlib's deflate at level 6, whose stream
// is position-determined, so a range of it resumes mid-stream.
func zlibGzipped(tb testing.TB, b []byte) []byte {
	stream, err := izlib.Deflate(nil, b, izlib.Params{Level: 6, WindowBits: -15, MemLevel: 8})
	if err != nil {
		tb.Fatal(err)
	}
	out := append([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3}, stream...)
	out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(b))
	return binary.LittleEndian.AppendUint32(out, uint32(len(b)))
}

// BenchmarkRangeReads reads 16 KiB at a time, as a torrent peer does, from a gzip of 48 MiB
// of text: in order, and at random offsets, with the range cache (after the first read,
// which rebuilds what it needs) and without. Its stream is preflate frames of 4 MiB, or, with
// rankflate taking it (as it takes streams of 64 MiB and more), chunks of 1 MiB.
func BenchmarkRangeReads(b *testing.B) {
	gz := zlibGzipped(b, text(1, 48<<20))
	for _, rankflate := range []bool{false, true} {
		name := "preflate"
		if rankflate {
			name = "rankflate"
		}
		b.Run(name, func(b *testing.B) {
			if rankflate {
				defer func(from int64) { deflate.RankflateFrom = from }(deflate.RankflateFrom)
				deflate.RankflateFrom = 1
			}
			benchmarkRangeReads(b, gz, name+"@1")
		})
	}
}

func benchmarkRangeReads(b *testing.B, gz []byte, op string) {
	ctx := context.Background()
	st, err := fsstore.Init(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	a := newArchive(b, st, Registry())
	d, err := a.Ingest(ctx, bytes.NewReader(gz), reassemble.Hint{Path: "big.gz"})
	if err != nil {
		b.Fatal(err)
	}
	found := false
	st.AllRecipes(func(r *reassemble.Recipe) error {
		found = found || r.Op == op
		return nil
	})
	if !found {
		b.Fatalf("no %s recipe", op)
	}
	const piece = 16 << 10
	pieces := d.Size / piece
	read := func(b *testing.B, a *reassemble.Archive, off int64) {
		r, err := a.OpenRange(ctx, d.ID, off, piece)
		if err != nil {
			b.Fatal(err)
		}
		got, err := io.ReadAll(r)
		r.Close()
		if err != nil || !bytes.Equal(got, gz[off:min(off+piece, int64(len(gz)))]) {
			b.Fatalf("[%d, +%d): %d bytes, %v", off, piece, len(got), err)
		}
	}
	for _, c := range []struct {
		name string
		a    *reassemble.Archive
	}{{"cached", newArchive(b, st, Registry())}, {"uncached", newArchive(b, st, Registry(), reassemble.WithRangeCache(0))}} {
		b.Run("sequential/"+c.name, func(b *testing.B) {
			for i := range b.N {
				read(b, c.a, int64(i)%pieces*piece)
			}
		})
		b.Run("random/"+c.name, func(b *testing.B) {
			rnd := rand.New(rand.NewPCG(1, 2))
			for range b.N {
				read(b, c.a, rnd.Int64N(pieces)*piece)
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

// byObject hides a store's StatsCounter and RecipeSummarizer, so Stats asks it an object at a
// time, as it did before them.
type byObject struct {
	reassemble.Store
	reassemble.StoredSizer
}

// checkedStats is a.Stats, checked against Stats asked of st an object at a time and against
// a gc dry run.
func checkedStats(t *testing.T, ctx context.Context, a *reassemble.Archive, st reassemble.Store, reg *reassemble.Registry) (reassemble.Stats, error) {
	t.Helper()
	s, err := a.Stats(ctx)
	if err != nil {
		return s, err
	}
	if gc, err := a.GC(ctx, reassemble.GCOptions{DryRun: true}); err != nil || gc != s.GC {
		t.Errorf("stats' gc %+v; a dry run %+v (%v)", s.GC, gc, err)
	}
	if _, ok := st.(reassemble.StatsCounter); ok {
		want, err := newArchive(t, byObject{st, st.(reassemble.StoredSizer)}, reg).Stats(ctx)
		got := s
		got.ProvisionalHeld = 0 // the archive's own
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("stats %+v;\nan object at a time %+v (%v)", got, want, err)
		}
	}
	return s, nil
}
