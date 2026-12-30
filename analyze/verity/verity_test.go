package verity

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"testing"

	"github.com/W-Floyd/go-reassemble/internal/veritytest"
	op "github.com/W-Floyd/go-reassemble/ops/verity"
)

// TestFind reads footers and descriptors with any one number made hostile.
func TestFind(t *testing.T) {
	const image = 3 * op.Block
	good := veritytest.Image(bytes.Repeat([]byte("image"), image/5+1)[:image], []byte{0xab, 0xcd}, true)
	foot := len(good) - footerLen
	meta := int(binary.BigEndian.Uint64(good[foot+20:]))
	desc := meta + headerLen + 40 // past the property's
	d := desc + 16
	type field struct {
		name  string
		at, n int
	}
	// Read all the same: the tree still lies where it says, and is compared with the image's.
	harmless := map[string]bool{"vbmeta's size 0x1001": true, "name's length 0x1": true, "salt's length 0x1": true}
	for _, f := range []field{
		{"vbmeta's offset", foot + 20, 8}, {"vbmeta's size", foot + 28, 8},
		{"signature's size", meta + 12, 8}, {"descriptors' block's size", meta + 20, 8},
		{"descriptors' offset", meta + 96, 8}, {"descriptors' size", meta + 104, 8},
		{"property's length", meta + headerLen + 8, 8}, {"descriptor's length", desc + 8, 8},
		{"version", d, 4}, {"image's size", d + 4, 8}, {"tree's offset", d + 12, 8}, {"tree's size", d + 20, 8},
		{"data blocks", d + 28, 4}, {"hash blocks", d + 32, 4}, {"roots", d + 36, 4},
		{"FEC's offset", d + 40, 8}, {"FEC's size", d + 48, 8},
		{"name's length", d + 88, 4}, {"salt's length", d + 92, 4},
	} {
		vs := []uint64{1, op.Block + 1, math.MaxInt64, math.MaxInt64 - op.Block + 1, 1 << 63, math.MaxUint64}
		if f.n == 4 {
			vs = []uint64{op.Block + 1, math.MaxInt32, 1 << 31, math.MaxUint32}
			if f.name != "version" {
				vs = append(vs, 1)
			}
		}
		for _, v := range vs {
			b := bytes.Clone(good)
			if f.n == 8 {
				binary.BigEndian.PutUint64(b[f.at:], v)
			} else {
				binary.BigEndian.PutUint32(b[f.at:], uint32(v))
			}
			n, p, err := find(bytes.NewReader(b), int64(len(b)))
			if err == nil && !(harmless[fmt.Sprintf("%s %#x", f.name, v)] && n == image) {
				t.Errorf("%s of %#x: taken, as %d bytes, %+v", f.name, v, n, p)
			}
		}
	}
	for _, tt := range []struct {
		name string
		b    []byte
		want int64
		salt string
	}{
		{"as made", good, image, "abcd"},
		{"no footer", good[:foot], 0, ""},
		{"nothing", nil, 0, ""},
	} {
		n, p, err := find(bytes.NewReader(tt.b), int64(len(tt.b)))
		if err != nil || n != tt.want || p.Salt != tt.salt {
			t.Errorf("%s: %d bytes, %+v, %v", tt.name, n, p, err)
		}
	}
}
