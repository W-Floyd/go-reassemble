// goflatecheck asks whether Go's own compress/zlib reproduces the compressed DWARF sections
// (SHF_COMPRESSED: a 24-byte header, then a zlib stream) of an ELF binary a Go toolchain linked,
// at which level, and how far the stream agrees where it does not. The stream is the toolchain's
// that linked it: run with GOTOOLCHAIN set to that version (outside this module, whose
// go.mod needs the newest).
//
//	go run ./spike/goflatecheck BINARY
package main

import (
	"bytes"
	"compress/zlib"
	"debug/elf"
	"fmt"
	"io"
	"os"
)

func main() {
	nb, _ := os.ReadFile(os.Args[1])
	f, _ := elf.NewFile(bytes.NewReader(nb))
	for _, s := range f.Sections {
		if s.Flags&elf.SHF_COMPRESSED == 0 {
			continue
		}
		raw := nb[s.Offset+24 : s.Offset+s.FileSize]
		plain, _ := io.ReadAll(io.LimitReader(mustOpen(s), int64(s.Size)+1))
		fmt.Printf("%-16s stream %8d plain %8d:", s.Name, len(raw), len(plain))
		for _, lvl := range []int{zlib.DefaultCompression, 1, 5, 6, 9} {
			var b bytes.Buffer
			w, _ := zlib.NewWriterLevel(&b, lvl)
			w.Write(plain)
			w.Close()
			eq := bytes.Equal(b.Bytes(), raw)
			common := 0
			for common < len(raw) && common < b.Len() && raw[common] == b.Bytes()[common] {
				common++
			}
			fmt.Printf(" L%d:%v(%d,%d)", lvl, eq, b.Len(), common)
		}
		fmt.Println()
	}
}

func mustOpen(s *elf.Section) io.Reader { r := s.Open(); return r }
