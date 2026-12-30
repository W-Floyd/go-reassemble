package zip

import (
	"archive/zip"
	"bytes"
	"hash/crc32"
	"slices"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// TestForetell: what is foretold is what is then streamed.
func TestForetell(t *testing.T) {
	make := func(described bool, files ...string) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		for _, f := range files {
			h := &zip.FileHeader{Name: "file " + f}
			if described {
				h.Method = zip.Deflate
				g, _ := w.CreateHeader(h)
				g.Write([]byte(f))
				continue
			}
			h.CRC32, h.CompressedSize64, h.UncompressedSize64 = crc32.ChecksumIEEE([]byte(f)), uint64(len(f)), uint64(len(f))
			g, _ := w.CreateRaw(h)
			g.Write([]byte(f))
		}
		w.Close()
		return b.Bytes()
	}
	plain := make(false, "a", strings.Repeat("b", 5000), "", "c")
	for _, tt := range []struct {
		name string
		b    []byte
		ok   bool
	}{
		{"sizes first", plain, true},
		{"sizes last", make(true, "a", strings.Repeat("b", 5000), "c"), true},
		{"no files", make(false), false},
		{"cut short", plain[:len(plain)-1], false},
		{"empty", nil, false},
	} {
		got, err := Analyzer{}.Foretell(bytes.NewReader(tt.b), int64(len(tt.b)))
		if (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
		}
		if err != nil {
			continue
		}
		var want []int64
		if err := (Analyzer{}).Stream(t.Context(), bytes.NewReader(tt.b), int64(len(tt.b)), func(s reassemble.Span) error {
			if s.Len > 0 {
				want = append(want, s.Off+s.Len)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, streamed %v", tt.name, got, want)
		}
	}
}
