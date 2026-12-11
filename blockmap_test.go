package reassemble

import (
	"bytes"
	"context"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

const bs = 4096

type extent struct {
	file      int
	fileBlock int64
	block     int64 // where it sits in the image
	count     int64
}

func randBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	return b
}

// layout writes files into an image at the extents, and random metadata blocks.
func layout(rng *rand.Rand, size int64, files [][]byte, extents []extent, meta []int64) []byte {
	img := make([]byte, size)
	for _, e := range extents {
		src := files[e.file][min(int64(len(files[e.file])), e.fileBlock*bs):min(int64(len(files[e.file])), (e.fileBlock+e.count)*bs)]
		copy(img[e.block*bs:], src) // the rest of a tail block stays zero
	}
	for _, b := range meta {
		copy(img[b*bs:], randBytes(rng, bs))
	}
	return img
}

func TestBlockMap(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	a, b := randBytes(rng, 5*bs), randBytes(rng, 3*bs+100)
	withZeroBlock := append(append(randBytes(rng, bs), make([]byte, bs)...), randBytes(rng, bs)...)

	tests := []struct {
		name    string
		size    int64
		files   [][]byte
		extents []extent
		meta    []int64
	}{
		{"contiguous", 32 * bs, [][]byte{a, b}, []extent{{0, 0, 2, 5}, {1, 0, 10, 4}}, []int64{0, 1, 20}},
		{"fragmented out of order", 32 * bs, [][]byte{a}, []extent{{0, 3, 4, 2}, {0, 0, 12, 3}}, []int64{0}},
		{"same content twice", 32 * bs, [][]byte{a, a}, []extent{{0, 0, 2, 5}, {1, 0, 20, 5}}, []int64{0}},
		{"partial tail block", 16 * bs, [][]byte{b}, []extent{{0, 0, 3, 4}}, nil},
		{"image not block aligned", 16*bs + 1234, [][]byte{a}, []extent{{0, 0, 1, 5}}, []int64{15}},
		{"zero block inside a file", 16 * bs, [][]byte{withZeroBlock}, []extent{{0, 0, 5, 3}}, []int64{0}},
		{"no sources", 8 * bs, nil, nil, []int64{0, 7}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			img := layout(rng, tt.size, tt.files, tt.extents, tt.meta)
			sources := make([]Source, len(tt.files))
			for i, f := range tt.files {
				sources[i] = Source{ID: string(rune('A' + i)), Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(f)), nil }}
			}
			m, err := Map(bytes.NewReader(img), sources, bs)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := m.Build(&out, func(i int) (io.ReaderAt, error) { return bytes.NewReader(tt.files[i]), nil }); err != nil {
				t.Fatal(err)
			}
			got := out.Bytes()
			if int64(len(got)) != tt.size {
				t.Fatalf("rebuilt %d bytes, want %d", len(got), tt.size)
			}
			// Every block is rebuilt exactly except metadata and a partial last block, which
			// come out as zeros for the delta to fill in.
			isMeta := map[int64]bool{}
			for _, b := range tt.meta {
				isMeta[b] = true
			}
			for off := int64(0); off < tt.size; off += bs {
				end := min(off+bs, tt.size)
				want := img[off:end]
				if isMeta[off/bs] || end-off < bs {
					want = make([]byte, end-off)
				}
				if !bytes.Equal(got[off:end], want) {
					t.Errorf("block %d differs", off/bs)
				}
			}
			roundTripDelta(t, got, img)
		})
	}
}

// roundTripDelta checks that a zstd delta from the rebuilt image restores the original.
func roundTripDelta(t *testing.T, rebuilt, orig []byte) {
	t.Helper()
	if _, err := exec.LookPath("zstd"); err != nil {
		t.Skip("zstd not on PATH")
	}
	dir := t.TempDir()
	ref, target, delta, out := filepath.Join(dir, "ref"), filepath.Join(dir, "orig"), filepath.Join(dir, "d"), filepath.Join(dir, "out")
	for p, b := range map[string][]byte{ref: rebuilt, target: orig} {
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	z, ctx := ZstdPatch{}, context.Background()
	if err := z.Encode(ctx, ref, target, delta); err != nil {
		t.Fatal(err)
	}
	if err := z.Decode(ctx, ref, delta, out); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, orig) {
		t.Fatal("delta round trip is not byte-exact")
	}
}
