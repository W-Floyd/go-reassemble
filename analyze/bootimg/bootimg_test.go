package bootimg_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func text(seed int) []byte {
	var b bytes.Buffer
	for i := range 3000 {
		fmt.Fprintf(&b, "line %d of %d\n", i, seed)
	}
	return b.Bytes()
}

func gz(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

// zImage is a stub, the gzip stream of plain, and the stub's own trailer.
func zImage(plain []byte) []byte {
	stub := bytes.Repeat([]byte{0xa0, 0xe1}, 8200)
	binary.LittleEndian.PutUint32(stub[0x24:], 0x016f2818)
	return append(append(stub, gz(plain)...), make([]byte, 60)...)
}

func pad(b []byte, page int) []byte {
	return append(b, make([]byte, (page-len(b)%page)%page)...)
}

// image lays out a boot image of the header version (-1: pre-versioned, with a device-tree
// table): its header page, then each section padded to the page.
func image(ver int, sections ...[]byte) []byte {
	le := binary.LittleEndian
	page := 2048
	if ver >= 3 {
		page = 4096
	}
	h := make([]byte, page)
	copy(h, "ANDROID!")
	le.PutUint32(h[8:], uint32(len(sections[0])))
	if ver >= 3 {
		le.PutUint32(h[12:], uint32(len(sections[1])))
		le.PutUint32(h[40:], uint32(ver))
	} else {
		le.PutUint32(h[16:], uint32(len(sections[1])))
		le.PutUint32(h[36:], uint32(page))
		if len(sections) > 2 {
			le.PutUint32(h[40:], uint32(len(sections[2]))) // the device-tree table's size
		}
	}
	out := h
	for _, s := range sections {
		out = append(out, pad(bytes.Clone(s), page)...)
	}
	return out
}

func TestBootImage(t *testing.T) {
	kernel, ramdisk, dt := zImage(text(1)), gz(text(2)), bytes.Repeat([]byte("dt"), 5000)
	for _, tt := range []struct {
		name   string
		data   []byte
		stored [][]byte // plain texts that must be stored
	}{
		{"pre-versioned, with a device-tree table", image(-1, kernel, ramdisk, dt), [][]byte{text(1), text(2), dt}},
		{"v3", image(3, kernel, ramdisk), [][]byte{text(1), text(2)}},
		{"trailing bytes", append(image(-1, kernel, ramdisk, dt), 1, 2, 3), [][]byte{text(1), text(2), dt}},
		{"no ramdisk", image(3, kernel, nil), [][]byte{text(1)}},
		{"gzip kernel, not a zImage", image(-1, gz(text(1)), ramdisk, dt), [][]byte{text(1), text(2), dt}},
		{"a section past the end", image(-1, kernel, ramdisk, dt)[:3000], nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := reassemble.New(memstore.New(), builtin.Registry(), reassemble.WithLog(t.Logf))
			defer a.Close()
			ctx := context.Background()
			d, err := a.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "boot.img"})
			if err != nil {
				t.Fatal(err)
			}
			rs, err := a.Store().Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(rs) > 0 && rs[0].Meta != nil && rs[0].Meta.Analyzer == "bootimg@1"; got != (tt.stored != nil) {
				t.Errorf("decomposed by bootimg@1: %v", got)
			}
			for i, p := range tt.stored {
				dg := reassemble.NewDigester(reassemble.DefaultHash)
				dg.Write(p)
				if ok, err := a.Exists(dg.Sum().ID); err != nil || !ok {
					t.Errorf("plain text %d not stored: %v", i, err)
				}
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Fatalf("rebuild: %v", err)
			}
		})
	}
}
