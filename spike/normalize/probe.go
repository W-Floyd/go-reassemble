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
	if len(ofs) == len(nfs) {
		type dk struct{ attr, form uint64 }
		diff, tot := map[dk]int{}, map[dk]int{}
		for i := range ofs {
			f, g := ofs[i], nfs[i]
			if f.pos != g.pos || f.size != g.size {
				fmt.Println("  layouts differ at field", i)
				break
			}
			k := dk{f.attr, f.form}
			tot[k]++
			if !bytes.Equal(oi[f.pos:f.pos+int(f.size)], ni[g.pos:g.pos+int(g.size)]) {
				diff[k]++
			}
		}
		os_, ns := data(fo, ".debug_str"), data(fn, ".debug_str")
		cstr := func(b []byte, o int) string {
			e := bytes.IndexByte(b[o:], 0)
			return string(b[o : o+e])
		}
		var same, other int
		deltas := map[int64]int{}
		for i := range ofs {
			f, g := ofs[i], nfs[i]
			if f.form != 0x0e || f.attr != 3 {
				continue
			}
			ov, nv := int(le.Uint32(oi[f.pos:])), int(le.Uint32(ni[g.pos:]))
			if ov == nv {
				continue
			}
			if cstr(os_, ov) == cstr(ns, nv) {
				same++
				deltas[int64(nv-ov)]++
			} else {
				other++
			}
		}
		fmt.Printf("  changed names: same string %d, different string %d, distinct offset deltas %d\n", same, other, len(deltas))
		for k, n := range diff {
			fmt.Printf("  differing: attr %#04x form %#04x: %d of %d fields\n", k.attr, k.form, n, tot[k])
		}
	}
	// strp as the ordinal of its string's first use, the ordinal-to-offset table kept beside it
	ordinal := func(info []byte, fs []field) ([]byte, []byte) {
		out := append([]byte(nil), info...)
		id := map[uint32]uint32{}
		var tab []uint32
		for _, f := range fs {
			if f.form != 0x0e {
				continue
			}
			v := le.Uint32(info[f.pos:])
			n, ok := id[v]
			if !ok {
				n = uint32(len(tab))
				id[v] = n
				tab = append(tab, v)
			}
			le.PutUint32(out[f.pos:], n)
		}
		t := make([]byte, 4*len(tab))
		var prev uint32
		for i, v := range tab {
			le.PutUint32(t[4*i:], v-prev)
			prev = v
		}
		return out, t
	}
	oo, ot := ordinal(oi, ofs)
	no, nt := ordinal(ni, nfs)
	fmt.Printf("  strp as first-use ordinal: info %d + table %d = %d (table %d strings)\n", size(oo, no), size(ot, nt), size(oo, no)+size(ot, nt), len(nt)/4)
	// strp as (index of the string holding it, offset into that string): needs .debug_str, no table
	rank := func(info []byte, fs []field, str []byte) []byte {
		starts := []int{0}
		for i, c := range str {
			if c == 0 && i+1 < len(str) {
				starts = append(starts, i+1)
			}
		}
		out := append([]byte(nil), info...)
		for _, f := range fs {
			if f.form != 0x0e {
				continue
			}
			v := int(le.Uint32(info[f.pos:]))
			i := sort.SearchInts(starts, v+1) - 1
			le.PutUint32(out[f.pos:], uint32(i)<<8|uint32(min(v-starts[i], 255)))
		}
		return out
	}
	ro, rn := rank(oi, ofs, data(fo, ".debug_str")), rank(ni, nfs, data(fn, ".debug_str"))
	fmt.Printf("  strp as string index: info %d (no table)\n", size(ro, rn))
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
