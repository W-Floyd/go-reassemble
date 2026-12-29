//go:build !js

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"

	"github.com/klauspost/compress/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

type file struct {
	name string
	b    []byte
}

func lines(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 0))
	var b bytes.Buffer
	for b.Len() < n {
		fmt.Fprintf(&b, "%x line %d of text\n", r.Uint64(), r.IntN(1000))
	}
	return b.Bytes()[:n]
}

func zipped(level uint16, fs ...file) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range fs {
		m, _ := w.CreateHeader(&zip.FileHeader{Name: f.name, Method: level})
		m.Write(f.b)
	}
	w.Close()
	return b.Bytes()
}

func tarred(fs ...file) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range fs {
		w.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.b)), Typeflag: tar.TypeReg})
		w.Write(f.b)
	}
	w.Close()
	return b.Bytes()
}

func gzipped(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	w.Name = "a name"
	w.Write(b)
	w.Close()
	return out.Bytes()
}

type memSpill struct{ bytes.Buffer }

func (m *memSpill) Finish() (io.ReaderAt, error) { return bytes.NewReader(m.Bytes()), nil }

// A receiver with another file builds the target from it and the blobs it says it lacks, and
// those are few where the files share content; a damaged file costs downloads, not the build.
func TestBasis(t *testing.T) {
	ctx := context.Background()
	a := reassemble.New(memstore.New(), builtin.Registry())
	defer a.Close()
	var same []file
	for i := range 20 {
		same = append(same, file{fmt.Sprintf("same%d", i), lines(uint64(i), 50<<10)})
	}
	was, is := file{"changed", lines(100, 50<<10)}, file{"changed", lines(200, 50<<10)}
	old, now := append(same[:20:20], was), append(same[:20:20], is)
	target := zipped(zip.Deflate, now...)
	nested := zipped(zip.Deflate, file{"in.zip", target}, file{"in.tar", tarred(now...)}, is)
	tgz := gzipped(tarred(now...))
	cut := zipped(zip.Deflate, old...)
	torn := bytes.Clone(cut)
	for i := 1000; i < len(torn)-4000; i += 9000 {
		torn[i] ^= 0x55
	}
	// One changed file of 50 KB, and what the containers hold beside: far under the 1 MB of all.
	const little, whole = 100 << 10, 2 << 20
	for _, c := range []struct {
		name          string
		target, basis []byte
		most          int64 // bytes of blobs still lacking
	}{
		{"zip from zip", target, zipped(zip.Deflate, old...), little},
		{"zip from stored zip", target, zipped(zip.Store, old...), little},
		{"zip from tar.gz", target, gzipped(tarred(old...)), little},
		{"tar.gz from zip", tgz, zipped(zip.Deflate, old...), little},
		{"tar.gz from tar", tgz, tarred(old...), little},
		{"nested from zip", nested, zipped(zip.Deflate, old...), little},
		{"zip from nested", target, zipped(zip.Deflate, file{"deep.tar.gz", gzipped(tarred(file{"x.zip", zipped(zip.Deflate, old...)}))}), little},
		{"itself", target, target, 0},
		{"unrelated", target, lines(9, 100<<10), whole},
		{"empty", target, nil, whole},
		{"cut short", target, cut[:len(cut)/2], whole},
		{"torn", target, torn, whole},
		{"torn tar.gz", target, gzipped(tarred(old...))[:300<<10], whole},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, err := a.Ingest(ctx, bytes.NewReader(c.target), reassemble.Hint{Path: "f"})
			if err != nil {
				t.Fatal(err)
			}
			p, err := a.ParcelPlan(ctx, d.ID)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			w, err := newWanted(&p.Head)
			if err != nil {
				t.Fatal(err)
			}
			st := memstore.New()
			got := map[reassemble.Hash]bool{}
			held := func(h reassemble.Hash) bool { return got[h] }
			b := &basis{algo: p.Head.Hash, names: w.names,
				sizes: func() map[int64]bool { _, s := w.lacks(held); return s },
				spill: func() spill { return &memSpill{} },
				found: func(id reassemble.Hash, in io.ReaderAt, off, n int64) {
					buf := make([]byte, n)
					if _, err := in.ReadAt(buf, off); err != nil && err != io.EOF {
						t.Fatal(err)
					}
					if d := st.PutBlob(buf); d.ID != id {
						t.Fatalf("found %s where %s is", id, d.ID)
					}
					got[id] = true
				}}
			if err := b.look(ctx, bytes.NewReader(c.basis), 0, int64(len(c.basis)), 0); err != nil {
				t.Fatal(err)
			}
			need, _ := w.lacks(held)
			var size int64
			var ids []reassemble.Hash
			for _, n := range need {
				size += n.Size
				ids = append(ids, n.ID)
			}
			if size > c.most {
				t.Errorf("lacks %d bytes in %d blobs, want at most %d", size, len(need), c.most)
			}
			q, err := a.ParcelBlobs(ctx, ids)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			q.WriteTo(&out)
			hd, off, err := reassemble.ReadParcelHead(bytes.NewReader(out.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range hd.Blobs {
				raw := out.Bytes()[off : off+x.Stored]
				off += x.Stored
				if x.Zstd {
					z, _ := zstd.NewReader(nil)
					raw, err = z.DecodeAll(raw, nil)
					z.Close()
					if err != nil {
						t.Fatal(err)
					}
				}
				st.PutBlob(raw)
			}
			for _, r := range w.recipes {
				if _, err := st.PutRecipe(r); err != nil {
					t.Fatal(err)
				}
			}
			r := reassemble.New(st, builtin.Registry())
			defer r.Close()
			var built bytes.Buffer
			if err := r.Build(ctx, d.ID, &built); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(built.Bytes(), c.target) {
				t.Fatal("built other bytes")
			}
			t.Logf("lacks %d bytes in %d of %d blobs", size, len(need), len(w.blobs))
		})
	}
}
