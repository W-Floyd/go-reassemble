package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"sort"
)

type mode int

const (
	asIs     mode = iota
	prevSame      // difference from the previous value of the same attribute and form
	relDie        // difference from the DIE's own offset (unit-relative references: from its offset in the unit)
)

// transform rewrites the fixed-width fields pick selects, in place in a copy. With inverse it
// undoes that, reading each field's difference and writing the value back.
func transform(info []byte, fs []field, pick func(field) mode) []byte {
	return apply(info, fs, pick, false)
}

func apply(info []byte, fs []field, pick func(field) mode, inverse bool) []byte {
	out := append([]byte(nil), info...)
	type key struct{ attr, form uint64 }
	prev := map[key]uint64{}
	for _, f := range fs {
		m := pick(f)
		if m == asIs || (f.size != 4 && f.size != 8) {
			continue
		}
		var v uint64
		if f.size == 4 {
			v = uint64(binary.LittleEndian.Uint32(info[f.pos:]))
		} else {
			v = binary.LittleEndian.Uint64(info[f.pos:])
		}
		var d uint64
		switch m {
		case prevSame:
			k := key{f.attr, f.form}
			if inverse {
				d = v + prev[k]
				prev[k] = d
			} else {
				d = v - prev[k]
				prev[k] = v
			}
		case relDie:
			if inverse {
				d = v + uint64(f.die-f.unit)
			} else {
				d = v - uint64(f.die-f.unit)
			}
		}
		if f.size == 4 {
			binary.LittleEndian.PutUint32(out[f.pos:], uint32(d))
		} else {
			binary.LittleEndian.PutUint64(out[f.pos:], d)
		}
	}
	return out
}

func dwarfProbe(fo, fn *elf.File, data func(*elf.File, string) []byte) {
	oi, oa := data(fo, ".debug_info"), data(fo, ".debug_abbrev")
	ni, na := data(fn, ".debug_info"), data(fn, ".debug_abbrev")
	ofs, err := walk(oi, oa)
	if err != nil {
		fmt.Println("old:", err)
		return
	}
	nfs, err := walk(ni, na)
	if err != nil {
		fmt.Println("new:", err)
		return
	}
	// what the fixed-width fields are
	type key struct{ attr, form uint64 }
	count, nbytes := map[key]int{}, map[key]int{}
	for _, f := range nfs {
		if f.size == 4 || f.size == 8 {
			count[key{f.attr, f.form}]++
			nbytes[key{f.attr, f.form}] += f.size
		}
	}
	var ks []key
	for k := range count {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return nbytes[ks[i]] > nbytes[ks[j]] })
	fmt.Printf(".debug_info: %d bytes, %d attributes; fixed-width 4/8-byte fields by bytes:\n", len(ni), len(nfs))
	for _, k := range ks[:min(len(ks), 12)] {
		fmt.Printf("  attr %#04x form %#04x: %7d fields, %8d bytes\n", k.attr, k.form, count[k], nbytes[k])
	}
	base := size(oi, ni)
	fmt.Printf("  plain delta %d\n", base)
	isRef := func(f field) bool { return f.form == 0x13 || f.form == 0x10 }
	isAddr := func(f field) bool { return f.form == 0x01 }
	isOff := func(f field) bool { return f.form == 0x17 || f.form == 0x0e || f.form == 0x1f }
	for _, v := range []struct {
		name string
		pick func(field) mode
	}{
		{"addresses, previous", func(f field) mode {
			if isAddr(f) {
				return prevSame
			}
			return asIs
		}},
		{"section offsets and strp, previous", func(f field) mode {
			if isOff(f) {
				return prevSame
			}
			return asIs
		}},
		{"references, previous", func(f field) mode {
			if isRef(f) {
				return prevSame
			}
			return asIs
		}},
		{"references, relative to the DIE", func(f field) mode {
			if isRef(f) {
				return relDie
			}
			return asIs
		}},
		{"all three, references previous", func(f field) mode {
			switch {
			case isRef(f), isAddr(f), isOff(f):
				return prevSame
			}
			return asIs
		}},
		{"all three, references relative", func(f field) mode {
			switch {
			case isRef(f):
				return relDie
			case isAddr(f), isOff(f):
				return prevSame
			}
			return asIs
		}},
	} {
		to, tn := transform(oi, ofs, v.pick), transform(ni, nfs, v.pick)
		ok := "round trip ok"
		if !bytes.Equal(apply(tn, nfs, v.pick, true), ni) || !bytes.Equal(apply(to, ofs, v.pick, true), oi) {
			ok = "ROUND TRIP FAILS"
		}
		fmt.Printf("  %-38s %8d  (%s)\n", v.name, size(to, tn), ok)
	}
}
