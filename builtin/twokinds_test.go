package builtin

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"hash/crc32"
	"runtime"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestTwoKinds stores bytes that are a file in one place and a member's deflate stream in
// another: in either order, or at once, ingest unpacks the stream and the file has its aliases.
func TestTwoKinds(t *testing.T) {
	text := bytes.Repeat([]byte("one line of the text\n"), 500)
	var inner bytes.Buffer
	zw := zip.NewWriter(&inner)
	w, _ := zw.Create("a.txt")
	w.Write(text)
	zw.Close()
	zr, err := zip.NewReader(bytes.NewReader(inner.Bytes()), int64(inner.Len()))
	if err != nil {
		t.Fatal(err)
	}
	off, _ := zr.File[0].DataOffset()
	stream := inner.Bytes()[off:][:zr.File[0].CompressedSize64]
	stored := func(fs ...file) []byte {
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		for _, f := range fs {
			w, err := zw.CreateRaw(&zip.FileHeader{Name: f.name, Method: zip.Store, CRC32: crc32.ChecksumIEEE(f.data), CompressedSize64: uint64(len(f.data)), UncompressedSize64: uint64(len(f.data))})
			if err != nil {
				t.Fatal(err)
			}
			w.Write(f.data)
		}
		zw.Close()
		return b.Bytes()
	}
	a, s := file{"a.zip", inner.Bytes()}, file{"stream.bin", stream}
	for _, tt := range []struct {
		name  string
		tops  [][]byte
		procs int
		ref   bool // the last is named by a ref, as the CLI does
		runs  int
	}{
		{"file first", [][]byte{stored(s, a)}, 1, false, 1},
		{"stream first", [][]byte{stored(a, s)}, 1, false, 1},
		{"in turn, file first", [][]byte{stored(s), inner.Bytes()}, 4, false, 1},
		{"in turn, stream first", [][]byte{inner.Bytes(), stored(s)}, 4, false, 1},
		{"the file a ref, last", [][]byte{inner.Bytes(), stream}, 4, true, 1},
		{"file nested apart", [][]byte{stored(file{"b.zip", stored(s)}, a)}, 4, false, 20},
		{"at once, 2 cores", [][]byte{stored(a, s)}, 2, false, 20},
		{"at once, 4 cores", [][]byte{stored(s, a)}, 4, false, 20},
	} {
		for _, effort := range []reassemble.Effort{reassemble.EffortStore, reassemble.EffortFull} {
			t.Run(fmt.Sprint(tt.name, " ", effort), func(t *testing.T) {
				defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(tt.procs))
				for run := range tt.runs * 2 {
					var st reassemble.Store = memstore.New()
					if run%2 == 0 {
						fst, err := fsstore.Init(t.TempDir())
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { fst.Close() }) // after the archives
						st = fst
					}
					ctx := context.Background()
					for _, b := range tt.tops {
						d, err := newArchive(t, st, Registry(), reassemble.WithEffort(effort)).Ingest(ctx, bytes.NewReader(b), reassemble.Hint{Path: "top"})
						if err != nil {
							t.Fatal(err)
						}
						if tt.ref {
							if err := st.SetRef("top", d.ID); err != nil {
								t.Fatal(err)
							}
						}
					}
					ar := newArchive(t, st, Registry())
					if ok, _ := ar.Exists(ref(text).Ref.ID); ok != (effort == reassemble.EffortFull) {
						t.Errorf("run %d: unpacked by ingest: %v", run, ok)
					}
					for n := 0; ; n++ {
						rep, err := ar.Rescan(ctx)
						if err != nil || n > 5 {
							t.Fatalf("rescan %d: %+v, %v", n, rep, err)
						}
						if rep.Tried == 0 {
							break
						}
					}
					syn, _ := st.Note("reassemble:synthetic")
					real, _ := st.Note("reassemble:real")
					if id := ref(stream).Ref.ID.String(); slices.Contains(syn, id) && !slices.Contains(real, id) {
						t.Errorf("run %d: the file is marked synthetic", run)
					}
					if run == 1 || run == 0 { // as builds that did not look left it
						if err := st.DeleteNote("reassemble:real", ref(stream).Ref.ID.String()); err != nil {
							t.Fatal(err)
						}
						if err := st.AddNote("reassemble:synthetic", []string{ref(stream).Ref.ID.String()}); err != nil {
							t.Fatal(err)
						}
						ar = newArchive(t, st, Registry())
					}
					if _, err := ar.Aliases(ctx); err != nil {
						t.Fatal(err)
					}
					if ok, _ := ar.Exists(ref(text).Ref.ID); !ok {
						t.Errorf("run %d: the stream was not unpacked", run)
					}
					if as, _ := st.Aliases(ref(stream).Ref.ID); len(as) == 0 {
						t.Errorf("run %d: the file has no aliases", run)
					}
				}
			})
		}
	}
}
