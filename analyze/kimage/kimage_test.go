package kimage

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/W-Floyd/go-lzma/lzma"
	goxz "github.com/W-Floyd/go-lzma/xz"
)

func TestFiles(t *testing.T) {
	pack := func(plain []byte) []byte {
		b, err := goxz.New(lzma.XZ5_8_5, 6, false).Compress(t.Context(), nil, plain)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	header := make([]byte, 1024)
	copy(header[257:], "ustar")
	tar, text := pack(header), pack([]byte("text"))
	gz := []byte("\x1f\x8b\x08 a configuration")
	config := slices.Concat([]byte("IKCFG_ST"), gz, []byte("IKCFG_ED"))
	code := make([]byte, 100)
	for _, c := range []struct {
		name  string
		parts [][]byte
		want  string            // names and kinds, in order
		holds map[string][]byte // by name
	}{
		{"none", [][]byte{code}, "", nil},
		{"all", [][]byte{code, config, code, tar, code, text, text}, "config.gz: kheaders.tar.xz:kheaders data.xz: data-2.xz:", map[string][]byte{"config.gz": gz, "kheaders.tar.xz": tar, "data-2.xz": text}},
		{"configuration last", [][]byte{text, config}, "data.xz: config.gz:", map[string][]byte{"config.gz": gz}},
		{"configuration between", [][]byte{text, config, text}, "data.xz: config.gz: data-2.xz:", nil},
		{"two before the configuration", [][]byte{text, code, tar, config}, "data.xz: kheaders.tar.xz:kheaders config.gz:", nil},
		{"xz in the configuration", [][]byte{[]byte("IKCFG_ST"), gz, text, []byte("IKCFG_ED"), tar}, "config.gz: kheaders.tar.xz:kheaders", nil},
		{"configuration not gzip", [][]byte{[]byte("IKCFG_ST"), code, []byte("IKCFG_ED")}, "", nil},
		{"configuration without an end", [][]byte{[]byte("IKCFG_ST"), gz}, "", nil},
		{"end before start", [][]byte{[]byte("IKCFG_ED"), []byte("IKCFG_ST"), gz}, "", nil},
		{"false headers", [][]byte{bytes.Repeat(text[:12], 5), code, text}, "data.xz:", map[string][]byte{"data.xz": text}},
	} {
		b := slices.Concat(c.parts...)
		var got []string
		at := 0
		for _, f := range files(b) {
			got = append(got, f.name+":"+f.kind)
			if f.off < at || f.end <= f.off || f.end > len(b) {
				t.Fatalf("%s: %s at %d to %d, after %d", c.name, f.name, f.off, f.end, at)
			}
			at = f.end
			if want, ok := c.holds[f.name]; ok && !bytes.Equal(b[f.off:f.end], want) {
				t.Errorf("%s: %s holds %q", c.name, f.name, b[f.off:f.end])
			}
		}
		if g := strings.Join(got, " "); g != c.want {
			t.Errorf("%s: %q, want %q", c.name, g, c.want)
		}
	}
}
