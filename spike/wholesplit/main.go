// wholesplit asks why one delta of a whole ELF binary is larger than the sum of deltas of its
// sections: it prints, for the whole binary and for each section, the patch's covers, its size
// before and after zstd, and what a section's delta costs inside the whole.
//
//	go run ./spike/wholesplit OLD NEW
package main

import (
	"bytes"
	"context"
	"debug/elf"
	"fmt"
	"io"
	"os"

	rf "github.com/W-Floyd/go-rankflate"

	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
)

func diff(old, new []byte) (hdiffpatch.Info, int) {
	p, err := hdiffpatch.Diff(old, new, 4)
	if err != nil {
		panic(err)
	}
	info, err := hdiffpatch.Patch(bytes.NewReader(old), int64(len(old)), bytes.NewReader(p), int64(len(p)), int64(len(new)), io.Discard)
	if err != nil {
		panic(err)
	}
	return info, len(p)
}

func comp(s *elf.Section) string {
	if s.Flags&elf.SHF_COMPRESSED != 0 {
		return fmt.Sprintf(" (compressed, %d inflated)", s.Size)
	}
	return ""
}

func main() {
	ob, _ := os.ReadFile(os.Args[1])
	nb, _ := os.ReadFile(os.Args[2])
	fo, _ := elf.NewFile(bytes.NewReader(ob))
	fn, _ := elf.NewFile(bytes.NewReader(nb))
	info, n := diff(ob, nb)
	fmt.Printf("whole: patch %d, covers %d, uncompressed %d\n", n, info.Covers, info.UncompressedSize)
	sum, cov := 0, int64(0)
	var cat1, cat2 []byte
	for _, sn := range fn.Sections {
		so := fo.Section(sn.Name)
		if so == nil || sn.Type == elf.SHT_NOBITS || sn.Size == 0 {
			continue
		}
		a := ob[so.Offset : so.Offset+so.FileSize]
		b := nb[sn.Offset : sn.Offset+sn.FileSize]
		cat1, cat2 = append(cat1, a...), append(cat2, b...)
		i, n := diff(a, b)
		sum += n
		cov += i.Covers
		if sn.Size > 100000 {
			fmt.Printf("  %-16s %9d -> %9d%s: patch %8d, covers %6d, uncompressed %9d\n", sn.Name, len(a), len(b), comp(sn), n, i.Covers, i.UncompressedSize)
		}
	}
	fmt.Printf("sections: patches %d, covers %d\n", sum, cov)
	inflated(fo, fn, ob, nb)
	rankflated(fo, fn, ob, nb)
	info, n = diff(cat1, cat2)
	fmt.Printf("sections concatenated (%d -> %d): patch %d, covers %d, uncompressed %d\n", len(cat1), len(cat2), n, info.Covers, info.UncompressedSize)
}

// inflated decomposes each compressed section (a 24-byte header, then a zlib stream) with
// preflate and prints what keeping it as its text and corrections would cost: the corrections of
// the new section (stored whole) and the delta of its text against the old one's.
func inflated(fo, fn *elf.File, ob, nb []byte) {
	const chdr = 24
	totalCorr, totalDelta := 0, 0
	for _, sn := range fn.Sections {
		so := fo.Section(sn.Name)
		if so == nil || sn.Flags&elf.SHF_COMPRESSED == 0 || so.Flags&elf.SHF_COMPRESSED == 0 {
			continue
		}
		pn, cn, used, err := preflate.Analyze(nb[sn.Offset+chdr+2:sn.Offset+sn.FileSize], 0)
		if err != nil {
			fmt.Printf("  %-16s preflate: %v\n", sn.Name, err)
			continue
		}
		po, _, _, err := preflate.Analyze(ob[so.Offset+chdr+2:so.Offset+so.FileSize], 0)
		if err != nil {
			fmt.Printf("  %-16s preflate (old): %v\n", sn.Name, err)
			continue
		}
		_, d := diff(po, pn)
		fmt.Printf("  %-16s stream %8d bytes (%d used) -> text %9d + corrections %6d; text delta %8d\n", sn.Name, sn.FileSize-chdr, used, len(pn), len(cn), d)
		totalCorr += len(cn)
		totalDelta += d
	}
	fmt.Printf("compressed sections as text: corrections %d + text deltas %d = %d\n", totalCorr, totalDelta, totalCorr+totalDelta)
}

// rankflated is inflated through go-rankflate: its side information and index for the new
// section, and the delta of its text against the old one's.
func rankflated(fo, fn *elf.File, ob, nb []byte) {
	const chdr = 24
	var lastSide []byte
	analyze := func(b []byte) ([]byte, *rf.Result, int, error) {
		var plain, side bytes.Buffer
		r, err := rf.AnalyzeStream(context.Background(), bytes.NewReader(b), int64(len(b)), &plain, &side, &rf.Options{Verify: true})
		lastSide = side.Bytes()
		return plain.Bytes(), r, side.Len(), err
	}
	totalSide, totalDelta, totalSideDelta := 0, 0, 0
	for _, sn := range fn.Sections {
		so := fo.Section(sn.Name)
		if so == nil || sn.Flags&elf.SHF_COMPRESSED == 0 || so.Flags&elf.SHF_COMPRESSED == 0 {
			continue
		}
		pn, r, side, err := analyze(nb[sn.Offset+chdr+2 : sn.Offset+sn.FileSize])
		if err != nil {
			fmt.Printf("  %-16s rankflate: %v\n", sn.Name, err)
			continue
		}
		sideN := lastSide
		po, _, _, err := analyze(ob[so.Offset+chdr+2 : so.Offset+so.FileSize])
		if err != nil {
			fmt.Printf("  %-16s rankflate (old): %v\n", sn.Name, err)
			continue
		}
		_, d := diff(po, pn)
		_, sd := diff(lastSide, sideN)
		totalSideDelta += sd
		fmt.Printf("  %-16s rankflate: text %9d + side %6d (%d chunks, %d adapted, K %d), side as a delta %6d; text delta %8d\n", sn.Name, len(pn), side, len(r.Index.Chunks), r.Adapted, r.Params.K, sd, d)
		totalSide += side
		totalDelta += d
	}
	fmt.Printf("compressed sections as text, rankflate: side %d (as deltas %d) + text deltas %d = %d (%d)\n", totalSide, totalSideDelta, totalDelta, totalSide+totalDelta, totalSideDelta+totalDelta)
}
