package splash_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/jpeg"
	"math/rand"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// jpegSeed is a small JPEG of random pixels, distinct per seed so each picture
// is its own bytes.
func jpegSeed(t *testing.T, seed int64) []byte {
	t.Helper()
	r := rand.New(rand.NewSource(seed))
	m := image.NewRGBA(image.Rect(0, 0, 64, 64))
	for i := range m.Pix {
		m.Pix[i] = byte(r.Intn(256))
	}
	var b bytes.Buffer
	if err := jpeg.Encode(&b, m, &jpeg.Options{Quality: 90}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

type pic struct {
	name string
	data []byte
}

// buildSplash lays a splash image out like the real format: a 0x10 header, a
// directory of 52-byte records, then each picture at an 8-byte-aligned offset
// with padding before and between -- so the image has residue the splice must
// keep literal. Records are written out of offset order to exercise Sorted.
func buildSplash(pics []pic) []byte {
	const recSize = 52
	header := make([]byte, 0x10)
	copy(header, "splash\x00\x00")
	binary.LittleEndian.PutUint32(header[8:], uint32(len(pics)))

	table := make([]byte, len(pics)*recSize)
	body := &bytes.Buffer{}
	base := int64(0x10 + len(table))
	offs := make([]int64, len(pics))
	for i, p := range pics {
		// pad to leave a gap of residue, then 8-byte align
		body.Write(bytes.Repeat([]byte{0xee}, 16))
		for (base+int64(body.Len()))%8 != 0 {
			body.WriteByte(0)
		}
		offs[i] = base + int64(body.Len())
		body.Write(p.data)
	}
	// Fill the table in reverse so on-disk order differs from offset order.
	for i := len(pics) - 1; i >= 0; i-- {
		o := i * recSize
		copy(table[o:o+20], pics[i].name)
		binary.LittleEndian.PutUint32(table[o+0x14:], uint32(offs[i]))
		binary.LittleEndian.PutUint32(table[o+0x18:], uint32(len(pics[i].data)))
		binary.LittleEndian.PutUint32(table[o+0x1c:], 1280)
		binary.LittleEndian.PutUint32(table[o+0x20:], 720)
		copy(table[o+0x28:o+0x2c], "JPEG")
	}
	out := append(append(append([]byte{}, header...), table...), body.Bytes()...)
	return append(out, bytes.Repeat([]byte{0xcc}, 0x40)...) // trailing residue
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

// TestSplash: a splash image is decomposed into its directory's named pictures
// -- each stored as its own exact bytes under its directory label -- and
// rebuilds byte-exact, residue and all.
func TestSplash(t *testing.T) {
	pics := []pic{
		{"modelx_1280x720", jpegSeed(t, 1)},
		{"modely_1920x720", jpegSeed(t, 2)},
		{"modelz_1280x720", jpegSeed(t, 3)},
	}
	data := buildSplash(pics)

	a := reassemble.New(memstore.New(), builtin.Registry(), reassemble.WithLog(t.Logf))
	defer a.Close()
	ctx := context.Background()
	d, err := a.Ingest(ctx, bytes.NewReader(data), reassemble.Hint{Path: "splash.img"})
	if err != nil {
		t.Fatal(err)
	}
	rs, err := a.Store().Recipes(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) == 0 || rs[0].Meta == nil || rs[0].Meta.Analyzer != "splash@1" {
		t.Fatalf("not split by splash: %+v", rs)
	}
	var paths []string
	for _, e := range rs[0].Meta.Entries {
		paths = append(paths, e.Path)
	}
	want := []string{"modelx_1280x720.jpg", "modely_1920x720.jpg", "modelz_1280x720.jpg"}
	if len(paths) != len(want) {
		t.Fatalf("members %v, want %v", paths, want)
	}
	for i, w := range want {
		if paths[i] != w {
			t.Errorf("member %d = %q, want %q", i, paths[i], w)
		}
	}
	for _, p := range pics {
		if !exists(t, a, p.data) {
			t.Errorf("picture %s not stored as its exact bytes", p.name)
		}
	}
	var got bytes.Buffer
	if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("rebuild: err=%v exact=%v", err, bytes.Equal(got.Bytes(), data))
	}
}

// TestSplashRejects: blobs that carry the magic but are not a valid directory
// must not be claimed, and must rebuild whole.
func TestSplashRejects(t *testing.T) {
	jpg := jpegSeed(t, 9)
	good := buildSplash([]pic{{"a_1280x720", jpg}, {"b_1280x720", jpegSeed(t, 10)}})

	corrupt := func(fn func(b []byte)) []byte {
		b := append([]byte{}, good...)
		fn(b)
		return b
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"zero count", corrupt(func(b []byte) { binary.LittleEndian.PutUint32(b[8:], 0) })},
		{"count overflows file", corrupt(func(b []byte) { binary.LittleEndian.PutUint32(b[8:], 1<<20) })},
		{"offset inside directory", corrupt(func(b []byte) { binary.LittleEndian.PutUint32(b[0x10+0x14:], 0x12) })},
		{"size past EOF", corrupt(func(b []byte) { binary.LittleEndian.PutUint32(b[0x10+0x18:], 1<<30) })},
		{"not splash", append([]byte("SPLASH\x00\x00"), good[8:]...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := reassemble.New(memstore.New(), builtin.Registry())
			defer a.Close()
			ctx := context.Background()
			d, err := a.Ingest(ctx, bytes.NewReader(tc.data), reassemble.Hint{Path: "x.img"})
			if err != nil {
				t.Fatal(err)
			}
			rs, err := a.Store().Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rs {
				if r.Meta != nil && r.Meta.Analyzer == "splash@1" {
					t.Errorf("splash claimed %s", tc.name)
				}
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tc.data) {
				t.Fatalf("rebuild: err=%v exact=%v", err, bytes.Equal(got.Bytes(), tc.data))
			}
		})
	}
}
