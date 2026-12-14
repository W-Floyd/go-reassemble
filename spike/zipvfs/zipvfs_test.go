package zipvfs

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"testing"
)

// build lays out a ZIPVFS file as the samples are: pages out of order, a padded slot, a
// free slot, slack after the page map and stale bytes past the data area.
func build(t *testing.T, pages [][]byte, order []int, pad map[int]int) []byte {
	const pgsz = 512
	be := binary.BigEndian
	f := make([]byte, hdrSize+len(pages)*mapEntry+16) // 16 bytes of slack
	copy(f, "ZV-zlib")
	dataStart := int64(len(f))
	slot := func(page int64, payload []byte) int64 {
		off := int64(len(f))
		f = be.AppendUint16(f, uint16(page>>15))
		f = be.AppendUint32(f, uint32(page<<17|int64(len(payload))))
		f = append(f, payload...)
		return off
	}
	slot(0, bytes.Repeat([]byte{0xaa}, 20)) // free
	for _, i := range order {
		var z bytes.Buffer
		w := zlib.NewWriter(&z)
		w.Write(pages[i])
		w.Close()
		img := z.Bytes()
		off := slot(int64(i+1), append(img, bytes.Repeat([]byte{0x55}, pad[i])...))
		be.PutUint64(f[hdrSize+i*mapEntry:], uint64(off)<<24|uint64(len(img))<<7|uint64(min(pad[i], 127)))
	}
	dataEnd := int64(len(f))
	f = append(f, 1, 2, 3)
	for o, v := range map[int]int64{108: dataStart, 116: dataEnd, 140: int64(len(pages) * pgsz), 148: 1, 156: 20} {
		be.PutUint64(f[o:], uint64(v))
	}
	be.PutUint32(f[172:], pgsz)
	be.PutUint32(f[176:], 1)
	return f
}

func TestParse(t *testing.T) {
	pages := [][]byte{bytes.Repeat([]byte("a"), 512), bytes.Repeat([]byte("bc"), 256), make([]byte, 512)}
	data := build(t, pages, []int{2, 0, 1}, map[int]int{0: 3, 1: 200})
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := f.Regions(int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int64{}
	for _, r := range rs {
		kinds[r.Kind] += r.Len
	}
	want := map[string]int64{"slack": 16, "free": 26, "padding": 203, "slothdr": 18, "trailer": 3}
	for k, n := range want {
		if kinds[k] != n {
			t.Errorf("%s: %d bytes, want %d", k, kinds[k], n)
		}
	}
	if in, n := f.SortedByPage(); in != 2 || n != 3 {
		t.Errorf("in order %d of %d, want 2 of 3", in, n)
	}
	for _, s := range f.UsedSlots() {
		p, err := f.Inflate(s.Image(data))
		if err != nil || !bytes.Equal(p, pages[s.Page-1]) {
			t.Errorf("page %d: %v", s.Page, err)
		}
	}
}
