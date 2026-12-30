package builtin

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"sync"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestChunksPlaces: what is stored of a container, and built for it, is shown where it lies: read
// as a stream, or at random, and in what is decoded from it.
func TestChunksPlaces(t *testing.T) {
	gz := func(b []byte) []byte {
		var out bytes.Buffer
		w := gzip.NewWriter(&out)
		w.Write(b)
		w.Close()
		return out.Bytes()
	}
	noise := rnd(340, 200_000)
	inner := makeTar([]file{{"b", noise}, {"c", text(341, 60_000)}})
	igz := gz(inner)
	outer := makeTar([]file{{"a", rnd(342, 70_000)}, {"i.tar.gz", igz}})
	top := gz(outer)
	second := int64(512 + 70_144 + 512) // where in outer igz is

	var mu sync.Mutex
	seen := map[string]bool{} // "kind name under-kind at+len", and if so " to come" or " done"
	var a *reassemble.Archive
	a = newArchive(t, memstore.New(), Registry(), reassemble.WithProgressMin(1), reassemble.WithObserver(func(e reassemble.Event) {
		x, ok := e.(reassemble.TaskStarted)
		if !ok {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		cs := map[uint64]reassemble.TaskChunks{}
		for _, c := range a.Chunks(nil) {
			cs[c.ID] = c
		}
		for _, c := range cs {
			s := fmt.Sprintf("%s %s in %s %d+%d", c.Kind, c.Name, cs[c.Under].Name, c.At, c.Len)
			switch {
			case c.State == reassemble.ChunkWaiting:
				seen[s+" to come"] = true
			case c.State == reassemble.ChunkDone:
				seen[s+" done"] = true
			case c.ID == x.Status.ID:
				seen[s] = true
			}
		}
	}))
	expect := func(want ...string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		for _, w := range want {
			if !seen[w] {
				t.Errorf("not shown: %s", w)
			}
		}
		if t.Failed() {
			for s := range seen {
				t.Log(s)
			}
		}
		clear(seen)
	}
	d, err := a.Ingest(context.Background(), bytes.NewReader(top), reassemble.Hint{Path: "o.tar.gz"})
	if err != nil {
		t.Fatal(err)
	}
	expect(
		fmt.Sprintf("object o.tar in gzip@1 10+%d", len(top)-18),
		"object b in tar@2 512+200000",
		fmt.Sprintf("object i.tar.gz in tar@2 %d+%d", second, len(igz)),
	)
	if _, err := a.Verify(context.Background(), d.ID, false); err != nil {
		t.Fatal(err)
	}
	b := fmt.Sprintf("build splice@1 in splice@1 %d+%d", second, len(igz))
	expect(b+" to come", b, "build splice@1 in preflate@1 0+0 to come")
}

// hookedAt calls hook before each read at an offset.
type hookedAt struct {
	*bytes.Reader
	hook func(off int64)
}

func (r hookedAt) ReadAt(p []byte, off int64) (int, error) {
	r.hook(off)
	return r.Reader.ReadAt(p, off)
}

// TestZipForetold: where all of a zip's files are is shown while the first of them is read.
func TestZipForetold(t *testing.T) {
	z := makeZip([]file{{"a", rnd(343, 3_000_000)}, {"b", rnd(344, 2_000_000)}, {"c", rnd(345, 1000)}}, zip.Store)
	a := newArchive(t, memstore.New(), Registry(), reassemble.WithProgressMin(1))
	var got []int64
	if _, err := a.Ingest(context.Background(), hookedAt{bytes.NewReader(z), func(off int64) {
		if off < 1_000_000 || off > 2_900_000 {
			return
		}
		for _, c := range a.Chunks(nil) {
			if got == nil && c.Kind == "analyze" {
				got = c.Ends
			}
		}
	}}, reassemble.Hint{Path: "x.zip"}); err != nil {
		t.Fatal(err)
	}
	if n := len(got); n != 10 || got[n-1] != int64(len(z)) || got[1]-got[0] != 3_000_000 || got[4]-got[3] != 2_000_000 {
		t.Errorf("chunks end at %v, of %d bytes", got, len(z))
	}
}
