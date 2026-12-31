package carve_test

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"math/rand"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// noisyImage is a 128x128 image of random pixels, so neither encoder shrinks it
// below the carver's minimum file size.
func noisyImage() image.Image {
	r := rand.New(rand.NewSource(1))
	m := image.NewRGBA(image.Rect(0, 0, 128, 128))
	for i := range m.Pix {
		m.Pix[i] = byte(r.Intn(256))
	}
	return m
}

func jpegBytes(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := jpeg.Encode(&b, noisyImage(), &jpeg.Options{Quality: 90}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func pngBytes(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, noisyImage()); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func exists(t *testing.T, a *reassemble.Archive, b []byte) bool {
	t.Helper()
	dg := reassemble.NewDigester(reassemble.DefaultHash)
	dg.Write(b)
	ok, err := a.Exists(dg.Sum().ID)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// TestCarve: a blob of a header, a JPEG, a gap, a PNG and a trailer is carved
// into exactly those two images -- each stored as its own exact bytes, proving
// the extent parsers end them in the right place -- and rebuilds byte-exact.
func TestCarve(t *testing.T) {
	jpg, pg := jpegBytes(t), pngBytes(t)
	var blob bytes.Buffer
	blob.WriteString("HEADER-not-an-image\x00")
	jpgAt := blob.Len()
	blob.Write(jpg)
	blob.WriteString(strings.Repeat("\xa5", 40)) // a gap of residue
	pngAt := blob.Len()
	blob.Write(pg)
	blob.WriteString("TRAILER")
	data := blob.Bytes()

	a := reassemble.New(memstore.New(), builtin.Registry(), reassemble.WithLog(t.Logf))
	defer a.Close()
	ctx := context.Background()
	d, err := a.Ingest(ctx, bytes.NewReader(data), reassemble.Hint{Path: "blob.bin"})
	if err != nil {
		t.Fatal(err)
	}
	rs, err := a.Store().Recipes(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) == 0 || rs[0].Meta == nil || rs[0].Meta.Analyzer != "carve@1" {
		t.Fatalf("not carved: %+v", rs)
	}
	var paths []string
	for _, e := range rs[0].Meta.Entries {
		paths = append(paths, e.Path)
	}
	wantJPG, wantPNG := fmt.Sprintf("0x%06x.jpg", jpgAt), fmt.Sprintf("0x%06x.png", pngAt)
	if len(paths) != 2 || paths[0] != wantJPG || paths[1] != wantPNG {
		t.Errorf("members %v, want [%s %s]", paths, wantJPG, wantPNG)
	}

	// The carved members are the originals' exact bytes: proof the extents end
	// the files where they really end, not at a guess.
	if !exists(t, a, jpg) {
		t.Errorf("the carved JPEG is not the original's exact bytes")
	}
	if !exists(t, a, pg) {
		t.Errorf("the carved PNG is not the original's exact bytes")
	}

	var got bytes.Buffer
	if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("rebuild: err=%v exact=%v", err, bytes.Equal(got.Bytes(), data))
	}
}

// A blob with no embedded image, and one with a magic but no valid image after
// it, are left whole -- carve must not claim them.
func TestCarveLeavesNonImages(t *testing.T) {
	jpg := jpegBytes(t)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"random", func() []byte {
			b := make([]byte, 8192)
			rand.New(rand.NewSource(2)).Read(b)
			return b
		}()},
		{"false jpeg magic", append([]byte("\xff\xd8\xff"), bytes.Repeat([]byte("not a jpeg"), 400)...)},
		{"whole-file jpeg", jpg}, // a blob that IS one image: nothing to carve out
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := reassemble.New(memstore.New(), builtin.Registry())
			defer a.Close()
			ctx := context.Background()
			d, err := a.Ingest(ctx, bytes.NewReader(tc.data), reassemble.Hint{Path: "x.bin"})
			if err != nil {
				t.Fatal(err)
			}
			rs, err := a.Store().Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rs {
				if r.Meta != nil && r.Meta.Analyzer == "carve@1" {
					t.Errorf("carve claimed %s", tc.name)
				}
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tc.data) {
				t.Fatalf("rebuild: err=%v exact=%v", err, bytes.Equal(got.Bytes(), tc.data))
			}
		})
	}
}
