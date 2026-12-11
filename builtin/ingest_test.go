package builtin

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

type file struct {
	name string
	data []byte
}

// corpus is deterministic content: some compressible, some random, one empty.
func corpus(seed uint64) []file {
	rng := rand.New(rand.NewPCG(seed, 0))
	rnd := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		return b
	}
	return []file{
		{"etc/config.txt", bytes.Repeat([]byte("key=value\n"), 300)},
		{"bin/tool", rnd(70_000)},
		{"empty", nil},
		{"lib/libfoo.so", rnd(5000)},
	}
}

func makeTar(files []file) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range files {
		w.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.data)), Typeflag: tar.TypeReg})
		w.Write(f.data)
	}
	w.Close()
	return b.Bytes()
}

func makeZip(files []file, method uint16) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range files {
		fw, _ := w.CreateHeader(&zip.FileHeader{Name: f.name, Method: method})
		fw.Write(f.data)
	}
	w.Close()
	return b.Bytes()
}

// makeCpio writes the newc format, padded to 512 bytes as initramfs tools do.
func makeCpio(files []file) []byte {
	var b bytes.Buffer
	pad := func() {
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
	}
	entry := func(name string, mode int, data []byte) {
		fmt.Fprintf(&b, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name)+1, 0)
		b.WriteString(name)
		b.WriteByte(0)
		pad()
		b.Write(data)
		pad()
	}
	for _, f := range files {
		entry(f.name, 0o100644, f.data)
	}
	entry("TRAILER!!!", 0, nil)
	for b.Len()%512 != 0 {
		b.WriteByte(0)
	}
	return b.Bytes()
}

func TestIngestRebuild(t *testing.T) {
	files := corpus(1)
	nested := makeZip([]file{{"inner.tar", makeTar(files)}, {"readme", []byte("hello")}}, zip.Store)
	tests := []struct {
		name    string
		data    []byte
		wantOp  string // the recipe ingest must find for the top-level object; "" for none
		members int    // how many of files must be stored, decomposed out of it
	}{
		{"tar", makeTar(files), "splice@1", 3},
		{"cpio", makeCpio(files), "splice@1", 3},
		{"concatenated cpio", append(makeCpio(files[:2]), makeCpio(files[2:])...), "splice@1", 3},
		{"zip stored", makeZip(files, zip.Store), "splice@1", 3},
		{"zip deflated", makeZip(files, zip.Deflate), "splice@1", 0}, // members stay deflate streams
		{"tar in zip", nested, "splice@1", 3},
		{"not an archive", []byte("just some bytes"), "", 0},
		{"empty", nil, "", 0},
		{"truncated tar", makeTar(files)[:3000], "", 0},
	}
	stores := map[string]func(t *testing.T) reassemble.Store{
		"mem": func(t *testing.T) reassemble.Store { return memstore.New() },
		"fs": func(t *testing.T) reassemble.Store {
			s, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
	}
	for sname, newStore := range stores {
		for _, tt := range tests {
			t.Run(sname+"/"+tt.name, func(t *testing.T) {
				st := newStore(t)
				a := reassemble.New(st, Registry(), reassemble.WithLog(t.Logf))
				ctx := context.Background()
				d, err := a.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{})
				if err != nil {
					t.Fatal(err)
				}
				var got bytes.Buffer
				if err := a.Build(ctx, d.SHA256, &got); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got.Bytes(), tt.data) {
					t.Fatal("rebuild differs from the original")
				}
				if _, err := a.Verify(ctx, d.SHA256); err != nil {
					t.Fatal(err)
				}

				rs, err := st.Recipes(d.SHA256)
				if err != nil {
					t.Fatal(err)
				}
				_, blobErr := st.BlobSize(d.SHA256)
				switch {
				case tt.wantOp == "" && (len(rs) != 0 || blobErr != nil):
					t.Errorf("want the original stored as a blob, got %d recipes, blob: %v", len(rs), blobErr)
				case tt.wantOp != "" && (len(rs) != 1 || rs[0].Op != tt.wantOp):
					t.Errorf("want one %s recipe, got %d", tt.wantOp, len(rs))
				case tt.wantOp != "" && blobErr == nil:
					t.Error("the decomposed original's bytes are still stored")
				}

				stored := 0
				for _, f := range files {
					dg := reassemble.NewDigester()
					dg.Write(f.data)
					if _, err := st.BlobSize(dg.Sum().SHA256); err == nil && len(f.data) > 0 {
						stored++
					}
				}
				if stored != tt.members {
					t.Errorf("%d of the files are stored, want %d", stored, tt.members)
				}

				for _, dg := range []reassemble.Digest{{Kind: reassemble.KindMD5, Hex: d.MD5.String()}, {Kind: reassemble.KindSHA1, Hex: d.SHA1.String()}} {
					hs, err := a.Lookup(dg)
					if err != nil || len(hs) != 1 || hs[0] != d.SHA256 {
						t.Errorf("lookup %s: %v, %v", dg, hs, err)
					}
				}
			})
		}
	}
}

// Two releases sharing most files store the shared ones once.
func TestIngestDedup(t *testing.T) {
	st := memstore.New()
	a := reassemble.New(st, Registry())
	ctx := context.Background()
	v1 := corpus(1)
	v2 := append([]file{}, v1...)
	v2[1] = file{"bin/tool", append(bytes.Clone(v1[1].data), "patched"...)}
	for _, fs := range [][]file{v1, v2} {
		if _, err := a.Ingest(ctx, bytes.NewReader(makeTar(fs)), reassemble.Hint{}); err != nil {
			t.Fatal(err)
		}
	}
	var stored int64
	for _, f := range append(v1, v2[1]) {
		dg := reassemble.NewDigester()
		dg.Write(f.data)
		if n, err := st.BlobSize(dg.Sum().SHA256); err == nil {
			stored += n
		}
	}
	var unique int64
	for _, f := range append(v1, v2[1]) {
		unique += int64(len(f.data))
	}
	if stored != unique {
		t.Errorf("stored %d bytes of files, want each distinct file once: %d", stored, unique)
	}
}
