package builtin

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"path/filepath"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	zipvfsana "github.com/W-Floyd/go-reassemble/analyze/zipvfs"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// cut is b in parts of n bytes, the last what is left.
func cut(b []byte, n int) [][]byte { return slices.Collect(slices.Chunk(b, n)) }

// TestJoin: a rescan joins files stored in parts where it can be sure of them, whatever holds
// the parts, and leaves the rest. Either way all that was ingested still builds.
func TestJoin(t *testing.T) {
	zv0, res, _ := zipvfsFixture()
	nd0, _, _ := ndscFixture()
	zv, _ := paged(zv0, res, zvPage, 0, 0)
	nd, _ := paged(nd0, res, 64<<10, 0, 0)
	const zvLock, ndLock, gap = 2 * zvPage, 128 << 10, 64 << 10
	zvl, _ := paged(zv0, res, zvPage, zvLock, gap)
	zvPageGap, _ := paged(zv0, res, zvPage, zvLock, zvPage)
	ndl, _ := paged(nd0, res, 64<<10, ndLock, gap)
	lockUsed := bytes.Clone(zvl)
	lockUsed[zvLock+gap-1] = 1
	z := makeZip(corpus(1), zip.Deflate)
	z2 := makeZip(corpus(2), zip.Deflate)
	zv3, nd2, z4 := cut(zv, len(zv)/3+1), cut(nd, len(nd)/2+1), cut(z, len(z)/4+1)
	flip := func(b []byte) []byte {
		b = bytes.Clone(b)
		for i := range b {
			b[i] ^= 0x5a
		}
		return b
	}
	last := func(ps [][]byte) []byte { return ps[len(ps)-1] }
	type tarred []file
	for _, tt := range []struct {
		name    string
		tars    []tarred // each ingested as a tar
		loose   []file   // ingested as they are
		want    [][]byte // what is joined
		lock    int64    // where the analyzers have the lock gap, if not at 1 GiB
		whole   []byte   // ingested as it is, and decomposed, unless refused
		refused bool
	}{
		{name: "database by SQLite's names, across containers", want: [][]byte{zv},
			tars: []tarred{{{"m/x.db", zv3[0]}}, {{"m/x.001", zv3[1]}}, {{"m/x.002", zv3[2]}}}},
		{name: "ndsc database, numbered after its name", want: [][]byte{nd},
			tars: []tarred{{{"x.db", nd2[0]}, {"x.db.001", nd2[1]}}}},
		{name: "database cut after its lock gap", want: [][]byte{zvl}, lock: zvLock,
			loose: []file{{"x.db", zvl[:zvLock+gap+200]}, {"x.001", zvl[zvLock+gap+200:]}}},
		{name: "database cut in its lock gap", want: [][]byte{zvl}, lock: zvLock,
			loose: []file{{"x.db", zvl[:40_000]}, {"x.001", zvl[40_000:]}}},
		{name: "database past its lock gap, whole", lock: zvLock, whole: zvl},
		{name: "ndsc database past its lock gap, whole", lock: ndLock, whole: ndl},
		{name: "ndsc database cut in its lock gap", want: [][]byte{ndl}, lock: ndLock,
			loose: []file{{"x.db", ndl[:ndLock+5000]}, {"x.001", ndl[ndLock+5000:]}}},
		{name: "zip from 001", want: [][]byte{z},
			tars: []tarred{{{"a/x.zip.001", z4[0]}, {"a/x.zip.002", z4[1]}, {"a/x.zip.003", z4[2]}, {"a/x.zip.004", z4[3]}}}},
		{name: "zip from 000, loose", want: [][]byte{z},
			loose: []file{{"x.zip.000", z4[0]}, {"x.zip.001", z4[1]}, {"x.zip.002", z4[2]}, {"x.zip.003", z4[3]}}},
		{name: "zip with a comment, last part its end record's", want: [][]byte{withComment(z, "PK\x05\x06 a comment")},
			loose: []file{{"x.001", withComment(z, "PK\x05\x06 a comment")[:len(z)-10]}, {"x.002", withComment(z, "PK\x05\x06 a comment")[len(z)-10:]}}},
		{name: "two files of one directory", want: [][]byte{z, zv},
			tars: []tarred{{{"x.zip.001", z4[0]}, {"x.zip.002", z4[1]}, {"x.zip.003", z4[2]}, {"x.zip.004", z4[3]}, {"y.db", zv3[0]}, {"y.001", zv3[1]}, {"y.002", zv3[2]}}}},
		{name: "two releases, told apart by length", want: [][]byte{z, z2},
			tars: []tarred{{{"x.001", z[:60_000]}, {"x.002", z[60_000:]}}, {{"x.001", z2[:60_001]}, {"x.002", z2[60_001:]}}}},

		{name: "last part missing", loose: []file{{"x.db", zv3[0]}, {"x.001", zv3[1]}}},
		{name: "a page more", loose: []file{{"x.db", zv[:len(zv)-zvPage]}, {"x.001", append(bytes.Clone(zv[len(zv)-zvPage:]), make([]byte, zvPage)...)}}},
		{name: "a byte short of its last page", loose: []file{{"x.db", zv[:len(zv)-zvPage]}, {"x.001", zv[len(zv)-zvPage : len(zv)-1]}}},
		{name: "no lock gap where there is one", lock: zvLock, loose: []file{{"x.db", zv[:len(zv)-zvPage]}, {"x.001", zv[len(zv)-zvPage:]}}},
		{name: "a lock gap where there is none", loose: []file{{"x.db", zvl[:len(zvl)-zvPage]}, {"x.001", zvl[len(zvl)-zvPage:]}}},
		{name: "bytes in its lock gap, whole", lock: zvLock, whole: lockUsed, refused: true},
		{name: "a lock gap of one small page, whole", lock: zvLock, whole: zvPageGap, refused: true},
		{name: "a lock gap of one small page", lock: zvLock, loose: []file{{"x.db", zvPageGap[:len(zvPageGap)-zvPage]}, {"x.001", zvPageGap[len(zvPageGap)-zvPage:]}}},
		{name: "bytes in its lock gap", lock: zvLock, loose: []file{{"x.db", lockUsed[:len(zvl)-zvPage]}, {"x.001", lockUsed[len(zvl)-zvPage:]}}},
		{name: "last part missing, zip", loose: []file{{"x.001", z4[0]}, {"x.002", z4[1]}, {"x.003", z4[2]}}},
		{name: "first part missing", loose: []file{{"x.zip.002", z4[1]}, {"x.zip.003", z4[2]}, {"x.zip.004", z4[3]}}},
		{name: "middle part missing", loose: []file{{"x.001", z4[0]}, {"x.002", z4[1]}, {"x.004", z4[3]}}},
		{name: "a part more", loose: []file{{"x.001", z4[0]}, {"x.002", z4[1]}, {"x.003", z4[2]}, {"x.004", append(bytes.Clone(z4[3]), "PK"...)}}},
		{name: "a part a byte short", loose: []file{{"x.001", z4[0]}, {"x.002", z4[1][1:]}, {"x.003", z4[2]}, {"x.004", z4[3]}}},
		{name: "parts in another order", loose: []file{{"x.db", zv3[0]}, {"x.001", zv3[2]}, {"x.002", zv3[1]}}},
		{name: "a later part larger than the first", loose: []file{{"x.001", z[:1000]}, {"x.002", z[1000:]}}},
		{name: "whole files beside something numbered", loose: []file{{"x.db", zv}, {"x.001", []byte("a log")}, {"y.zip", z}, {"y.zip.001", []byte("another")}}},
		{name: "another directory's part", tars: []tarred{{{"a/x.db", nd2[0]}, {"b/x.001", nd2[1]}}}},
		{name: "right by its header, noise in the rest", loose: []file{{"x.db", zv3[0]}, {"x.001", flip(zv3[1])}, {"x.002", flip(zv3[2])}}},
		{name: "zip whose directory is noise", loose: []file{{"x.001", z4[0]}, {"x.002", z4[1]}, {"x.003", z4[2]}, {"x.004", slices.Concat(flip(last(z4)[:len(last(z4))-22]), z[len(z)-22:])}}},
		{name: "a middle part smaller", loose: []file{{"x.001", z[:60_000]}, {"x.002", z[60_000:60_100]}, {"x.003", z[60_100:]}}},
		{name: "two releases' parts, nothing telling which", tars: []tarred{
			{{"x.db", zv3[0]}, {"x.001", zv3[1]}, {"x.002", zv3[2]}}, {{"x.001", flip(zv3[1])}}}},
		{name: "no format's", loose: []file{{"log.001", bytes.Repeat([]byte("line\n"), 500)}, {"log.002", []byte("line\n")}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			reg := Registry()
			if tt.lock > 0 {
				reg = reassemble.NewRegistry()
				for _, op := range Ops() {
					if err := reg.RegisterOp(op); err != nil {
						t.Fatal(err)
					}
				}
				for i, an := range []reassemble.Analyzer{zipvfsana.Analyzer{LockOff: tt.lock}, zipvfsana.NDSC{LockOff: tt.lock}} {
					if err := reg.RegisterAnalyzer(an, i); err != nil {
						t.Fatal(err)
					}
				}
			}
			fs, err := fsstore.Init(filepath.Join(t.TempDir(), "s"))
			if err != nil {
				t.Fatal(err)
			}
			defer fs.Close()
			for _, st := range []reassemble.Store{memstore.New(), fs} {
				a := newArchive(t, st, reg, reassemble.WithLog(t.Logf))
				id := func(b []byte) reassemble.Hash { return reassemble.DefaultHash.Sum(b) }
				all := map[reassemble.Hash][]byte{}
				ingest := func(name string, b []byte) {
					d, err := a.Ingest(ctx, bytes.NewReader(b), reassemble.Hint{Path: name})
					if err != nil {
						t.Fatal(err)
					}
					if err := st.SetRef(d.ID.String()[:8]+"/"+name, d.ID); err != nil {
						t.Fatal(err)
					}
					all[d.ID] = b
				}
				for _, fs := range tt.tars {
					ingest("p.tar", makeTar(fs))
					for _, f := range fs {
						all[id(f.data)] = f.data
					}
				}
				for _, f := range tt.loose {
					ingest(f.name, f.data)
				}
				if tt.whole != nil {
					ingest("x.db", tt.whole)
				}
				rep, err := a.Rescan(ctx)
				if err != nil || rep.Joined != len(tt.want) {
					t.Fatalf("rescan: %+v, %v; want %d joined", rep, err, len(tt.want))
				}
				if rep, err := newArchive(t, st, reg).Rescan(ctx); err != nil || rep.Joined+rep.Tried+rep.Revised != 0 {
					t.Errorf("rescan again: %+v, %v; want nothing done", rep, err)
				}
				if err := a.ReleasePins(); err != nil {
					t.Fatal(err)
				}
				if _, err := a.GC(ctx, reassemble.GCOptions{PruneRecipes: true}); err != nil {
					t.Fatal(err)
				}
				joined := 0
				if err := st.ViewRows(func(v reassemble.View) error {
					if v.By == "join@1" {
						joined++
					}
					return nil
				}); err != nil || joined != len(tt.want) {
					t.Errorf("%d joined files are views, %v; want %d", joined, err, len(tt.want))
				}
				for _, w := range tt.want {
					all[id(w)] = w
				}
				b := newArchive(t, st, reg)
				for h, want := range all {
					var got bytes.Buffer
					if err := b.Build(ctx, h, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
						t.Errorf("%s of %d bytes does not build: %v", h, len(want), err)
					}
					if tt.lock == 0 {
						continue
					}
					edges := []int64{0, tt.lock - 1, tt.lock, tt.lock + 1, tt.lock + gap - 1, tt.lock + gap, tt.lock + gap + 1, int64(len(want))}
					for i, lo := range edges {
						for _, hi := range edges[i:] {
							if lo > hi || hi > int64(len(want)) {
								continue
							}
							r, err := b.OpenRange(ctx, h, lo, hi-lo)
							if err != nil {
								t.Fatal(err)
							}
							part, err := io.ReadAll(r)
							r.Close()
							if err != nil || !bytes.Equal(part, want[lo:hi]) {
								t.Errorf("%s: [%d,%d) of %d bytes: %d bytes, %v", h, lo, hi, len(want), len(part), err)
							}
						}
					}
				}
				if tt.whole != nil {
					if _, err := st.BlobSize(id(tt.whole)); (err == nil) != tt.refused {
						t.Errorf("whole: its blob: %v; want it kept: %v", err, tt.refused)
					}
				}
				// Joined, a file's bytes are stored once, as what it decomposes to.
				whole := slices.Concat(tt.want...)
				for h, p := range all {
					if _, err := st.BlobSize(h); err == nil && len(p) > 5000 && bytes.Contains(whole, p) {
						t.Errorf("%d bytes of a joined file are still a blob", len(p))
					}
				}
			}
		})
	}
}
