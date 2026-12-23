package sparse_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

const bs = 4096

type chunk struct {
	kind   uint16
	blocks int
	data   []byte
}

func raw(b []byte) chunk          { return chunk{0xcac1, len(b) / bs, b} }
func fill(n int, v ...byte) chunk { return chunk{0xcac2, n, v} }
func skip(n int) chunk            { return chunk{0xcac3, n, nil} }
func crc() chunk                  { return chunk{0xcac4, 0, []byte{1, 2, 3, 4}} }
func noise(seed byte, n int) []byte {
	b := make([]byte, n*bs)
	rand.NewChaCha8([32]byte{seed}).Read(b)
	return b
}

// image is chunks as a sparse image, its headers pad bytes longer than they need be.
func image(pad int, chunks ...chunk) []byte {
	le := binary.LittleEndian
	total := 0
	for _, c := range chunks {
		total += c.blocks
	}
	b := le.AppendUint32(nil, 0xed26ff3a)
	b = le.AppendUint16(b, 1)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint16(b, uint16(28+pad))
	b = le.AppendUint16(b, uint16(12+pad))
	for _, v := range []int{bs, total, len(chunks), 0} {
		b = le.AppendUint32(b, uint32(v))
	}
	b = append(b, make([]byte, pad)...)
	for _, c := range chunks {
		b = le.AppendUint16(b, c.kind)
		b = le.AppendUint16(b, 0)
		b = le.AppendUint32(b, uint32(c.blocks))
		b = le.AppendUint32(b, uint32(12+pad+len(c.data)))
		b = append(b, make([]byte, pad)...)
		b = append(b, c.data...)
	}
	return b
}

func patched(b []byte, off int, v uint32) []byte {
	b = slices.Clone(b)
	binary.LittleEndian.PutUint32(b[off:], v)
	return b
}

func TestSparse(t *testing.T) {
	a, b := noise(1, 5), noise(2, 40)
	zeros := func(n int) []byte { return make([]byte, n*bs) }
	whole := image(0, raw(a), skip(3), raw(b), fill(2, 0, 0, 0, 0), skip(300))
	expanded := slices.Concat(a, zeros(3), b, zeros(302))
	for _, tt := range []struct {
		name string
		path string
		data []byte
		want []byte // the child, nil if it is refused
	}{
		{"whole", "d/system.img", whole, expanded},
		{"no name", "", whole, expanded},
		{"longer headers", "system.img", image(4, raw(a), skip(1), raw(b)), slices.Concat(a, zeros(1), b)},
		{"filled, with a checksum", "system.img", image(0, raw(a), fill(2, 1, 2, 3, 4), crc(), fill(1, 0xff, 0xff, 0xff, 0xff), raw(b), fill(1, 1, 2, 3, 4), crc()),
			slices.Concat(a, bytes.Repeat([]byte{1, 2, 3, 4}, 2*bs/4), bytes.Repeat([]byte{0xff}, bs), b, bytes.Repeat([]byte{1, 2, 3, 4}, bs/4))},
		{"trailing bytes", "system.img", append(image(0, raw(a)), 1, 2, 3), a},
		{"an empty chunk", "system.img", image(0, raw(nil), raw(a), raw(nil)), a},
		// A super image's first block is reserved, and left out.
		{"a small gap first", "super.img", image(0, skip(1), raw(a), skip(400)), slices.Concat(zeros(1), a, zeros(400))},
		{"a later part", "super_2.img", image(0, skip(400), raw(a), skip(2), raw(b), skip(900)), slices.Concat(a, zeros(2), b)},
		{"the first part, by its name", "super.img_sparsechunk.0", image(0, skip(1), raw(a), skip(900)), slices.Concat(zeros(1), a)},
		{"a raw chunk past the end", "system.img", whole[:len(whole)-13], nil},
		{"a chunk's size not its blocks'", "system.img", patched(whole, 28+8, 12+bs), nil},
		{"an unknown chunk", "system.img", image(0, raw(a), chunk{0xcac5, 1, nil}), nil},
		{"no data", "system.img", image(0, skip(9), fill(2, 0, 0, 0, 0)), nil},
		{"many bytes declared", "system.img", image(0, raw(a), skip(8<<30/bs)), nil},
		{"more chunks than it has", "system.img", patched(whole, 20, 6), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			ar := reassemble.New(st, builtin.Registry(), reassemble.WithLog(t.Logf))
			defer ar.Close()
			ctx := context.Background()
			d, err := ar.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: tt.path})
			if err != nil {
				t.Fatal(err)
			}
			l, err := st.MembersIn(ctx, d.ID, "")
			if tt.want == nil {
				if err == nil {
					t.Errorf("listed: %+v", l)
				}
			} else if err != nil || l.Analyzer != "sparse@1" || len(l.Entries) != 1 || l.Entries[0].Name != "unsparsed" {
				t.Fatalf("lists %+v, %v", l, err)
			} else {
				var got bytes.Buffer
				if err := ar.Build(ctx, l.Entries[0].Member, &got); err != nil || !bytes.Equal(got.Bytes(), tt.want) {
					t.Errorf("its image is %d bytes, want %d as expanded (%v)", got.Len(), len(tt.want), err)
				}
			}
			var got bytes.Buffer
			if err := ar.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Errorf("rebuilt otherwise: %v", err)
			}
		})
	}
}
