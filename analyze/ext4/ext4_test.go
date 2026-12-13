package ext4

import (
	"bytes"
	"io"
	"math/rand/v2"
	"testing"

	goext4 "github.com/W-Floyd/go-ext4"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// TestFilePieces reads files through their block runs at every offset and several lengths,
// and compares each read with the file assembled block by block.
func TestFilePieces(t *testing.T) {
	const bs = 16
	image := make([]byte, 64*bs)
	rnd := rand.New(rand.NewPCG(1, 2))
	for i := range image {
		image[i] = byte(rnd.Uint32())
	}
	tests := []struct {
		name string
		runs []goext4.BlockRun
		size int64
	}{
		{"one run", []goext4.BlockRun{{Logical: 0, Physical: 3, Count: 4}}, 4 * bs},
		{"partial last block", []goext4.BlockRun{{Logical: 0, Physical: 3, Count: 4}}, 3*bs + 5},
		{"runs out of image order", []goext4.BlockRun{{Logical: 0, Physical: 40, Count: 2}, {Logical: 2, Physical: 7, Count: 3}}, 5 * bs},
		{"leading hole", []goext4.BlockRun{{Logical: 5, Physical: 10, Count: 2}}, 7 * bs},
		{"middle hole", []goext4.BlockRun{{Logical: 0, Physical: 1, Count: 1}, {Logical: 6, Physical: 20, Count: 2}}, 8*bs - 3},
		{"trailing hole", []goext4.BlockRun{{Logical: 0, Physical: 30, Count: 2}}, 9*bs + 1},
		{"all hole", nil, 3 * bs},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := make([]byte, (tt.size+bs-1)/bs*bs)
			for _, r := range tt.runs {
				copy(want[r.Logical*bs:], image[r.Physical*bs:(r.Physical+r.Count)*bs])
			}
			want = want[:tt.size]
			f := reassemble.NewPieces(bytes.NewReader(image), filePieces(tt.runs, bs, tt.size))
			if f.Size() != tt.size {
				t.Fatalf("size %d, want %d", f.Size(), tt.size)
			}
			if got, err := io.ReadAll(io.NewSectionReader(f, 0, tt.size)); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("sequential read differs (%v)", err)
			}
			for off := int64(0); off <= tt.size+1; off++ {
				for _, n := range []int{1, 7, bs, 2*bs + 3, int(tt.size) + 4} {
					p := make([]byte, n)
					k, err := f.ReadAt(p, off)
					end := min(off+int64(n), tt.size)
					wantN := int(max(end-off, 0))
					if k != wantN || !bytes.Equal(p[:k], want[min(off, tt.size):end]) {
						t.Fatalf("ReadAt(%d bytes, %d) = %d, %v", n, off, k, err)
					}
					if (err == io.EOF) != (k < n) || err != nil && err != io.EOF {
						t.Fatalf("ReadAt(%d bytes, %d): %d bytes, err %v", n, off, k, err)
					}
				}
			}
		})
	}
}
