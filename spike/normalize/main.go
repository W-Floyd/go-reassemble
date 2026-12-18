// normalize asks how much more a section's delta shrinks if the values in it that move with
// the layout are written as differences from their neighbours: the tables of addresses and
// offsets that hold the same differences in the next release while every value shifts. Each
// probe is an invertible, size-preserving transform of one section, and prints the delta of
// the new section against the old, plain and transformed, on inflated sections.
//
//	go run ./spike/normalize OLD NEW
package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"

	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
)

var le = binary.LittleEndian

func size(old, new []byte) int {
	p, err := hdiffpatch.Diff(old, new, 4)
	if err != nil {
		panic(err)
	}
	return len(p)
}

// qwordDelta writes each 8-byte value as its difference from the previous one.
func qwordDelta(b []byte) []byte {
	out := bytes.Clone(b)
	var prev uint64
	for o := 0; o+8 <= len(b); o += 8 {
		v := le.Uint64(b[o:])
		le.PutUint64(out[o:], v-prev)
		prev = v
	}
	return out
}

// strideDelta writes the 8-byte field at off of each stride-byte record as its difference
// from the previous record's.
func strideDelta(b []byte, stride, off int) []byte {
	out := bytes.Clone(b)
	var prev uint64
	for o := 0; o+stride <= len(b); o += stride {
		v := le.Uint64(b[o+off:])
		le.PutUint64(out[o+off:], v-prev)
		prev = v
	}
	return out
}

// pclntab: Go 1.18+ line table. After a 8-byte header and eight pointer-sized fields: the
// function table (entryoff, funcoff pairs) and the _func records it points to, whose fields
// are offsets into the name and pc tables. Every such field becomes its difference from the
// previous record's.
func pclntab(b []byte) ([]byte, error) {
	if len(b) < 72 || le.Uint32(b) != 0xfffffff1 {
		return nil, fmt.Errorf("not a go 1.20 pclntab")
	}
	nfunc := int(le.Uint64(b[8:]))
	pcln := int(le.Uint64(b[8+7*8:]))
	out := bytes.Clone(b)
	ft := pcln
	if ft+8*(nfunc+1) > len(b) {
		return nil, fmt.Errorf("functab past the end")
	}
	var pe, pf uint32
	for i := 0; i <= nfunc; i++ {
		e, f := le.Uint32(b[ft+8*i:]), le.Uint32(b[ft+8*i+4:])
		le.PutUint32(out[ft+8*i:], e-pe)
		le.PutUint32(out[ft+8*i+4:], f-pf)
		pe, pf = e, f
	}
	// _func: entryOff nameOff args deferreturn pcsp pcfile pcln npcdata cuOffset startLine,
	// then funcID flag _ nfuncdata, then npcdata+nfuncdata uint32s.
	var prev [10]uint32
	var prevData []uint32
	for i := 0; i < nfunc; i++ {
		fo := pcln + int(le.Uint32(b[ft+8*i+4:]))
		if fo+44 > len(b) {
			return nil, fmt.Errorf("func %d past the end", i)
		}
		for k := 0; k < 10; k++ {
			if k == 2 || k == 3 || k == 7 {
				continue // args, deferreturn, npcdata: small, and not moved by layout
			}
			v := le.Uint32(b[fo+4*k:])
			le.PutUint32(out[fo+4*k:], v-prev[k])
			prev[k] = v
		}
		npc, nfd := int(le.Uint32(b[fo+28:])), int(b[fo+43])
		for k := 0; k < npc+nfd && fo+44+4*k+4 <= len(b); k++ {
			v := le.Uint32(b[fo+44+4*k:])
			var p uint32
			if k < len(prevData) {
				p = prevData[k]
			}
			le.PutUint32(out[fo+44+4*k:], v-p)
			if k >= len(prevData) {
				prevData = append(prevData, v)
			} else {
				prevData[k] = v
			}
		}
	}
	return out, nil
}

func main() {
	ob, _ := os.ReadFile(os.Args[1])
	nb, _ := os.ReadFile(os.Args[2])
	fo, _ := elf.NewFile(bytes.NewReader(ob))
	fn, _ := elf.NewFile(bytes.NewReader(nb))
	data := func(f *elf.File, name string) []byte {
		s := f.Section(name)
		if s == nil {
			return nil
		}
		d, _ := s.Data()
		return d
	}
	dwarfProbe(fo, fn, data)
	for _, p := range []struct {
		section string
		name    string
		f       func([]byte) ([]byte, error)
	}{
		{".debug_addr", "qword delta", func(b []byte) ([]byte, error) { return qwordDelta(b), nil }},
		{".symtab", "st_value delta", func(b []byte) ([]byte, error) { return strideDelta(b, 24, 8), nil }},
		{".gopclntab", "functab and _func deltas", pclntab},
	} {
		a, b := data(fo, p.section), data(fn, p.section)
		ta, err := p.f(a)
		if err != nil {
			fmt.Printf("%-12s %v\n", p.section, err)
			continue
		}
		tb, _ := p.f(b)
		fmt.Printf("%-12s plain %8d, %s %8d\n", p.section, size(a, b), p.name, size(ta, tb))
	}
}
