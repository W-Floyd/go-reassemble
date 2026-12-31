package lkrom_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/lkrom"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

const (
	tableOff   = 0x20
	entrySize  = 16
	entryCount = 9
)

// image builds a synthetic TCSBLBS image: a header, a table of 9 (offset,size)
// pairs tiling [0x200, end) with no gaps, matching a real image's shape with
// placeholder content. Table order is deliberately not file order.
func image(t *testing.T) []byte {
	t.Helper()
	bounds := []uint64{0x200, 0x400, 0x1000, 0x1100, 0x2100, 0x2200, 0x2300, 0x2400, 0x3000, 0x3100}
	if len(bounds) != entryCount+1 {
		t.Fatalf("test bug: %d ranges for %d entries", len(bounds)-1, entryCount)
	}
	img := make([]byte, bounds[len(bounds)-1])
	copy(img, "ANDROID@TCSBLBS_")
	copy(img[0x18:], "V7  TEST")
	order := []int{8, 7, 6, 5, 4, 3, 2, 1, 0}
	le := binary.LittleEndian
	for slot, rangeIdx := range order {
		off := tableOff + slot*entrySize
		le.PutUint64(img[off:], bounds[rangeIdx])
		le.PutUint64(img[off+8:], bounds[rangeIdx+1]-bounds[rangeIdx])
	}
	copy(img[0x400:], "BL1C@TESTTAG")
	copy(img[0x2200:], "Ver:LB__")
	return img
}

func TestParseLKROM(t *testing.T) {
	img := image(t)
	if !lkrom.IsLKROM(img) || lkrom.IsLKROM(img[:4]) || lkrom.IsLKROM([]byte("ANDROID@")) {
		t.Fatal("IsLKROM")
	}
	other := append([]byte(nil), img...)
	copy(other, "ANDROID@KERN\x00\x00\x00\x00") // a boot image's header
	if lkrom.IsLKROM(other) {
		t.Error(`IsLKROM accepted an "ANDROID@" image without TCSBLBS_`)
	}
	lk, err := lkrom.ParseLKROM(img)
	if err != nil {
		t.Fatal(err)
	}
	if lk.VersionTag != "V7  TEST" || !lk.Contiguous() || len(lk.Entries) != entryCount {
		t.Fatalf("tag=%q contiguous=%v entries=%d", lk.VersionTag, lk.Contiguous(), len(lk.Entries))
	}
	sorted := lk.Sorted()
	if sorted[0].Offset != 0x200 || sorted[len(sorted)-1].Offset+sorted[len(sorted)-1].Size != uint64(len(img)) {
		t.Errorf("sorted range: first=%+v last=%+v", sorted[0], sorted[len(sorted)-1])
	}
	var sawBL1, sawTrailer bool
	for _, e := range sorted {
		switch e.Offset {
		case 0x400:
			sawBL1 = e.Tag == "BL1C@TESTTAG"
		case 0x2200:
			sawTrailer = e.Tag == "Ver:LB__"
		}
	}
	if !sawBL1 || !sawTrailer {
		t.Errorf("tags not found: BL1=%v trailer=%v", sawBL1, sawTrailer)
	}
}

// A full-base image carries the same table but with its 16 magic bytes
// replaced by a ciphertext block. IsLKROM must recognize it from the table
// structure, while a non-"ANDROID@" header whose table does NOT tile to EOF is
// still rejected, so the structural check isn't a catch-all.
func TestEncryptedMagic(t *testing.T) {
	ct := []byte{0xa9, 0x47, 0xad, 0x30, 0x16, 0x2d, 0xe0, 0x04, 0xde, 0xcf, 0xa5, 0x8d, 0xe9, 0xd3, 0xe0, 0xab}
	enc := image(t)
	copy(enc[:16], ct)
	if !lkrom.IsLKROM(enc) {
		t.Fatal("IsLKROM rejected an encrypted-magic image whose table tiles")
	}
	if !(lkrom.Analyzer{}).Sniff(enc[:0xb0], int64(len(enc)), reassemble.Hint{}) {
		t.Error("Sniff should match an encrypted-magic head given the real size")
	}
	lk, err := lkrom.ParseLKROM(enc)
	if err != nil {
		t.Fatal(err)
	}
	if lk.VersionTag != "V7  TEST" || !lk.Contiguous() {
		t.Errorf("parsed wrong: tag=%q contiguous=%v", lk.VersionTag, lk.Contiguous())
	}

	bad := image(t)
	copy(bad[:16], ct)
	binary.LittleEndian.PutUint64(bad[tableOff+4*entrySize+8:], 1) // break a middle entry's size
	if lkrom.IsLKROM(bad) {
		t.Error("IsLKROM accepted a non-magic image whose table does not tile")
	}
	short := image(t)
	copy(short[:16], ct)
	if (lkrom.Analyzer{}).Sniff(short[:0xb0], int64(len(short))+0x100, reassemble.Hint{}) {
		t.Error("Sniff accepted a table that stops short of the stated EOF")
	}
}

// Analyze decomposes the image into members that splice back to it byte-exact,
// and the ingested container really rebuilds -- the proof the proposal is
// stored on. Runs for both a clear- and an encrypted-magic image.
func TestAnalyzeRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name  string
		patch func([]byte)
	}{
		{"plain", func([]byte) {}},
		{"encmagic", func(b []byte) { copy(b[:16], bytes.Repeat([]byte{0xab}, 16)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img := image(t)
			tc.patch(img)
			a := reassemble.New(memstore.New(), builtin.Registry(), reassemble.WithLog(t.Logf))
			defer a.Close()
			ctx := context.Background()
			d, err := a.Ingest(ctx, bytes.NewReader(img), reassemble.Hint{Path: "lk.rom"})
			if err != nil {
				t.Fatal(err)
			}
			rs, err := a.Store().Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(rs) == 0 || rs[0].Meta == nil || rs[0].Meta.Analyzer != "lkrom@1" {
				t.Fatalf("not decomposed by lkrom@1: %+v", rs)
			}
			var paths []string
			for _, e := range rs[0].Meta.Entries {
				paths = append(paths, e.Path)
			}
			if len(paths) != entryCount {
				t.Fatalf("got %d members, want %d: %v", len(paths), entryCount, paths)
			}
			var sawTrailer, sawBL1 bool
			for _, p := range paths {
				sawTrailer = sawTrailer || p == "ver_lb.bin"
				sawBL1 = sawBL1 || p == "bl1c_testtag.bin"
			}
			if !sawTrailer || !sawBL1 {
				t.Errorf("expected named members missing in %v", paths)
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), img) {
				t.Fatalf("rebuild: err=%v equal=%v", err, bytes.Equal(got.Bytes(), img))
			}
		})
	}
}

func TestRealLKROM(t *testing.T) {
	p := os.Getenv("LKROM_SAMPLE")
	if p == "" {
		t.Skip("LKROM_SAMPLE not set")
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lk, err := lkrom.ParseLKROM(data)
	if err != nil {
		t.Fatal(err)
	}
	if !lk.Contiguous() {
		t.Error("a real image's table should tile contiguously")
	}
	last := lk.Sorted()[entryCount-1]
	if last.Offset+last.Size != uint64(len(data)) {
		t.Error("last entry should end at EOF")
	}
}
