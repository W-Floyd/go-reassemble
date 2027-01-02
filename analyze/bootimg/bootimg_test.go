package bootimg_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/W-Floyd/go-lz4/lz4"
	"github.com/W-Floyd/go-lz4/lz4frame"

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

type ramdisk struct {
	name string
	data []byte
}

// vendor lays out a vendor boot image: its header, the ramdisks one after another, the device
// tree and, in v4, the ramdisk table and the boot configuration.
func vendor(ver int, dtb, config []byte, disks ...ramdisk) []byte {
	le := binary.LittleEndian
	const page = 4096
	h := make([]byte, page)
	copy(h, "VNDRBOOT")
	le.PutUint32(h[8:], uint32(ver))
	le.PutUint32(h[12:], page)
	le.PutUint32(h[2096:], 2112)
	le.PutUint32(h[2100:], uint32(len(dtb)))
	var all, table []byte
	for _, d := range disks {
		e := make([]byte, 108)
		le.PutUint32(e, uint32(len(d.data)))
		le.PutUint32(e[4:], uint32(len(all)))
		copy(e[12:], d.name)
		table, all = append(table, e...), append(all, d.data...)
	}
	le.PutUint32(h[24:], uint32(len(all)))
	out := slices.Concat(h, pad(all, page), pad(bytes.Clone(dtb), page))
	if ver == 4 {
		le.PutUint32(out[2096:], 2128)
		le.PutUint32(out[2112:], uint32(len(table)))
		le.PutUint32(out[2116:], uint32(len(disks)))
		le.PutUint32(out[2120:], 108)
		le.PutUint32(out[2124:], uint32(len(config)))
		out = slices.Concat(out, pad(table, page), pad(bytes.Clone(config), page))
	}
	return out
}

// put is b with v at off.
func put(b []byte, off int, v uint32) []byte {
	b = bytes.Clone(b)
	binary.LittleEndian.PutUint32(b[off:], v)
	return b
}

func TestBootImage(t *testing.T) {
	kernel, disk, dt := zImage(text(1)), gz(text(2)), bytes.Repeat([]byte("dt"), 5000)
	legacy, _ := lz4frame.Program{Version: lz4.Version{Release: lz4.V1_8_2}, Level: 12, Legacy: true}.Compress(t.Context(), nil, text(3))
	config := bytes.Repeat([]byte("key=value\n"), 900)
	one, two := ramdisk{"", legacy}, []ramdisk{{"", legacy}, {"dlkm", gz(text(2))}}
	v4 := vendor(4, dt, config, two...)
	tableAt := len(v4) - len(pad(bytes.Clone(config), 4096)) - 4096
	for _, tt := range []struct {
		name   string
		data   []byte
		stored [][]byte // plain texts that must be stored
		paths  string   // of the sections, if it matters
	}{
		{"pre-versioned, with a device-tree table", image(-1, kernel, disk, dt), [][]byte{text(1), text(2), dt}, ""},
		{"v3", image(3, kernel, disk), [][]byte{text(1), text(2)}, ""},
		{"trailing bytes", append(image(-1, kernel, disk, dt), 1, 2, 3), [][]byte{text(1), text(2), dt}, ""},
		{"no ramdisk", image(3, kernel, nil), [][]byte{text(1)}, ""},
		{"gzip kernel, not a zImage", image(-1, gz(text(1)), disk, dt), [][]byte{text(1), text(2), dt}, ""},
		{"a section past the end", image(-1, kernel, disk, dt)[:3000], nil, ""},
		{"vendor v3", vendor(3, dt, nil, one), [][]byte{text(3), dt}, "ramdisk dtb"},
		{"vendor v4", vendor(4, dt, config, one), [][]byte{text(3), dt, config}, "ramdisk dtb bootconfig"},
		{"vendor v4, a partition", append(vendor(4, dt, config, one), make([]byte, 1<<20)...), [][]byte{text(3), dt, config}, "ramdisk dtb bootconfig"},
		{"vendor v4, two ramdisks", v4, [][]byte{text(3), text(2), dt, config}, "ramdisk.0 ramdisk-dlkm dtb bootconfig"},
		{"vendor v4, names alike or not a file's", vendor(4, dt, nil, ramdisk{"../a", legacy}, ramdisk{"b", gz(text(2))}, ramdisk{"b", kernel}), [][]byte{text(3), text(2), text(1), dt}, "ramdisk.0 ramdisk-b ramdisk.2 dtb"},
		{"vendor v4, no ramdisk or configuration", vendor(4, dt, nil), [][]byte{dt}, "dtb"},
		{"vendor v4, ramdisks that overlap", put(v4, tableAt+108+4, 5), [][]byte{dt, config}, "ramdisk dtb bootconfig"},
		{"vendor v4, a ramdisk past the section", put(v4, tableAt+108, 1<<31), [][]byte{dt, config}, "ramdisk dtb bootconfig"},
		{"vendor v4, more entries than table", put(v4, 2116, 1<<31), [][]byte{dt, config}, "ramdisk dtb bootconfig"},
		{"vendor v4, entries of no size", put(v4, 2120, 0), [][]byte{dt, config}, "ramdisk dtb bootconfig"},
		{"vendor v4, a table past the end", put(v4, 2112, 1<<31), nil, ""},
		{"vendor v4, cut short", v4[:9000], nil, ""},
		{"vendor v4, only a v3 header", v4[:2112], nil, ""},
		{"vendor v4, pages of no size", put(v4, 12, 0), nil, ""},
		{"vendor v5", put(v4, 8, 5), nil, ""},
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
			if got := len(rs) > 0 && rs[0].Meta != nil && rs[0].Meta.Analyzer == "bootimg@2"; got != (tt.stored != nil) {
				t.Errorf("decomposed by bootimg@2: %v", got)
			} else if got && tt.paths != "" {
				var paths []string
				for _, e := range rs[0].Meta.Entries {
					paths = append(paths, e.Path)
				}
				if got := strings.Join(paths, " "); got != tt.paths {
					t.Errorf("sections %q, want %q", got, tt.paths)
				}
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
