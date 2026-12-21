package partclone

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

type input []byte

func (b input) Size() int64                    { return int64(len(b)) }
func (b input) Open() (io.ReadCloser, error)   { return io.NopCloser(bytes.NewReader(b)), nil }
func (b input) ReaderAt() (io.ReaderAt, error) { return bytes.NewReader(b), nil }
func (b input) Stored() bool                   { return true }

func (b input) OpenRange(off, n int64) (io.ReadCloser, error) {
	return io.NopCloser(io.NewSectionReader(bytes.NewReader(b), off, n)), nil
}

// image is a format 0001 image of fs, written from partclone's layout with its CRC run a
// byte at a time: the head, the stored blocks with their checksums, and the states every k
// blocks.
func image(fs []byte, bs int, stored []bool, k int) (img, head, cps []byte) {
	head = make([]byte, HeadSize, HeadSize+len(stored)+8)
	copy(head, Magic)
	copy(head[15:], "EXTFS")
	copy(head[30:], "0001")
	used := 0
	for _, s := range stored {
		if s {
			used++
		}
	}
	binary.LittleEndian.PutUint32(head[36:], uint32(bs))
	binary.LittleEndian.PutUint64(head[40:], uint64(len(fs)))
	binary.LittleEndian.PutUint64(head[48:], uint64(len(stored)))
	binary.LittleEndian.PutUint64(head[56:], uint64(used))
	for _, s := range stored {
		head = append(head, map[bool]byte{false: 0, true: 1}[s])
	}
	head = append(head, BitMagic...)
	img = bytes.Clone(head)
	crc := Seed
	j := 0
	for b, s := range stored {
		if !s {
			continue
		}
		blk := fs[b*bs : (b+1)*bs]
		for range bs {
			crc = crc>>8 ^ table[(crc^uint32(blk[0]))&0xff]
		}
		img = binary.LittleEndian.AppendUint32(append(img, blk...), crc)
		if j++; k > 0 && j%k == 0 && j < used {
			cps = binary.LittleEndian.AppendUint32(cps, crc)
		}
	}
	return img, head, cps
}

// table is partclone's, as its init_crc32 makes it.
var table = func() (t [256]uint32) {
	for i := range t {
		c := uint32(i)
		for range 8 {
			if c&1 != 0 {
				c = c>>1 ^ 0xEDB88320
			} else {
				c >>= 1
			}
		}
		t[i] = c
	}
	return t
}()

// TestBuild builds images whole and by range, every offset for the small ones, against image.
func TestBuild(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	tests := []struct {
		name      string
		bs, total int
		stored    func(b int) bool
		k         int
		corrupt   bool // a checkpoint is wrong: Build refuses it
	}{
		{"every block", 64, 20, func(int) bool { return true }, 0, false},
		{"none stored", 64, 9, func(int) bool { return false }, 0, false},
		{"no blocks", 512, 0, func(int) bool { return true }, 0, false},
		{"alternate, checkpoints", 64, 40, func(b int) bool { return b%2 == 0 }, 3, false},
		{"checkpoints, one past the last", 32, 10, func(int) bool { return true }, 5, false},
		{"checkpoint per block", 16, 12, func(b int) bool { return b%5 != 1 }, 1, false},
		{"4 KiB blocks", 4096, 64, func(b int) bool { return b < 10 || b%7 == 0 }, 4, false},
		{"wrong checkpoint", 64, 40, func(b int) bool { return b%2 == 0 }, 3, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := make([]byte, tt.bs*tt.total)
			for i := range fs {
				fs[i] = byte(r.Uint32())
			}
			stored := make([]bool, tt.total)
			for b := range stored {
				stored[b] = tt.stored(b)
			}
			want, head, cps := image(fs, tt.bs, stored, tt.k)
			// Unstored blocks are never read.
			for b, s := range stored {
				if !s {
					clear(fs[b*tt.bs : (b+1)*tt.bs])
				}
			}
			if tt.corrupt {
				cps[1] ^= 1
			}
			ins := []reassemble.Input{input(fs), input(head)}
			sizes := []int64{int64(len(fs)), int64(len(head))}
			if len(cps) > 0 {
				ins, sizes = append(ins, input(cps)), append(sizes, int64(len(cps)))
			}
			params, _ := json.Marshal(Params{BlockSize: int64(tt.bs), Checkpoint: int64(tt.k)})
			size := int64(len(want))
			if err := (Op{}).Check(params, sizes, size); err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			err := (Op{}).Build(context.Background(), nil, params, ins, size, &got)
			if tt.corrupt {
				if err == nil {
					t.Fatal("built past a wrong checkpoint")
				}
				return
			}
			if err != nil || !bytes.Equal(got.Bytes(), want) {
				t.Fatalf("Build differs (%v)", err)
			}
			step := max(1, len(want)/500)
			for off := 0; off <= len(want); off += step {
				for _, n := range []int{1, 3, tt.bs + 4, 3*tt.bs + 1, len(want)} {
					var got bytes.Buffer
					if err := (Op{}).BuildRange(context.Background(), nil, params, ins, size, int64(off), int64(n), &got); err != nil {
						t.Fatalf("BuildRange(%d, %d): %v", off, n, err)
					}
					if w := want[off:min(off+n, len(want))]; !bytes.Equal(got.Bytes(), w) {
						t.Fatalf("BuildRange(%d, %d) differs", off, n)
					}
				}
			}
		})
	}
}

// TestCheck refuses inputs and sizes that are no image.
func TestCheck(t *testing.T) {
	head := func(total int64) int64 { return HeadSize + total + 8 }
	tests := []struct {
		params string
		inputs []int64
		size   int64
		ok     bool
	}{
		{`{"block_size":64}`, []int64{640, head(10)}, head(10) + 3*68, true},
		{`{"block_size":64}`, []int64{640, head(10)}, head(10) + 11*68, false},
		{`{"block_size":64}`, []int64{640, head(10)}, head(10) + 3*68 + 1, false},
		{`{"block_size":64}`, []int64{641, head(10)}, head(10), false},
		{`{"block_size":64}`, []int64{640, head(9)}, head(10), false},
		{`{"block_size":0}`, []int64{0, head(0)}, head(0), false},
		{`{"block_size":64,"checkpoint":2}`, []int64{640, head(10), 4}, head(10) + 3*68, true},
		{`{"block_size":64,"checkpoint":2}`, []int64{640, head(10)}, head(10) + 3*68, false},
		{`{"block_size":64,"checkpoint":3}`, []int64{640, head(10), 4}, head(10) + 3*68, false},
		{`{"block_size":64,"checkpoint":3}`, []int64{640, head(10)}, head(10) + 3*68, true},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprint(tt.params, tt.inputs, tt.size), func(t *testing.T) {
			if err := (Op{}).Check(json.RawMessage(tt.params), tt.inputs, tt.size); (err == nil) != tt.ok {
				t.Fatalf("Check: %v, want ok %v", err, tt.ok)
			}
		})
	}
}
