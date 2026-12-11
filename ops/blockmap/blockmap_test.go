package blockmap

import (
	"bytes"
	"context"
	"io"
	"math/rand/v2"
	"testing"

	"github.com/W-Floyd/go-reassemble/ops/zstdpatch"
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

func TestMapBuild(t *testing.T) {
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
			runs, size, err := Map(bytes.NewReader(img), sources, bs)
			if err != nil {
				t.Fatal(err)
			}
			if size != tt.size {
				t.Fatalf("mapped %d bytes, want %d", size, tt.size)
			}
			sizes := make([]int64, len(tt.files))
			for i, f := range tt.files {
				sizes[i] = int64(len(f))
			}
			if err := checkRuns(runs, bs, sizes, size); err != nil {
				t.Fatalf("Map made runs Check rejects: %v", err)
			}
			var out bytes.Buffer
			err = Build(context.Background(), &out, size, bs, runs, func(i int64) (io.ReaderAt, error) { return bytes.NewReader(tt.files[i]), nil })
			if err != nil {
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
			if _, _, err := zstdpatch.Encode(got, img); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRunsInputRoundTrip(t *testing.T) {
	runs := []Run{{0, 1, 2, 3}, {10, 0, 0, 1 << 40}}
	b := EncodeRuns(runs)
	got, err := readRuns(bytesInput(b))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(runs) || got[0] != runs[0] || got[1] != runs[1] {
		t.Fatalf("got %v, want %v", got, runs)
	}
}

type bytesInput []byte

func (b bytesInput) Size() int64                    { return int64(len(b)) }
func (b bytesInput) Open() (io.ReadCloser, error)   { return io.NopCloser(bytes.NewReader(b)), nil }
func (b bytesInput) ReaderAt() (io.ReaderAt, error) { return bytes.NewReader(b), nil }
func (b bytesInput) Stored() bool                   { return true }
