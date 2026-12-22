package main

import (
	"encoding/binary"
	"slices"
)

// A program is Courgette's encoded form of the instructions: code items in order of their
// method's adjusted index, each instruction's units with its pool indices zeroed and followed
// by the indices, adjusted: a pool entry paired with one of the old file takes its index.

type adjust [refHandle + 1][]uint32 // new index -> adjusted index, per kind

// identityAdjust is a file's own numbering.
func identityAdjust(d *dex) *adjust {
	a := &adjust{}
	sizes := d.poolSizes()
	for k := range a {
		a[k] = make([]uint32, sizes[k])
		for i := range a[k] {
			a[k][i] = uint32(i)
		}
	}
	return a
}

func (d *dex) poolSizes() [refHandle + 1]int {
	return [refHandle + 1]int{refString: len(d.strings), refType: len(d.types), refProto: len(d.protos),
		refField: len(d.fields), refMethod: len(d.methods), refCallSite: d.mapCount(0x0007), refHandle: d.handles}
}

// adjustTo numbers nd's pools by od's: an entry reading the same, under nd's naming, as one of
// od's takes its index, the rest follow od's last in nd's order.
func adjustTo(od, nd *dex) *adjust {
	a := &adjust{}
	text := func(d *dex, k refKind, i uint32) string {
		if k == refCallSite || k == refHandle {
			return string(rune(i)) // no pairing: kept as they are
		}
		return d.ref(k, i)
	}
	os, ns := od.poolSizes(), nd.poolSizes()
	for k := range a {
		old := make(map[string]uint32, os[k])
		for i := range os[k] {
			old[text(od, refKind(k), uint32(i))] = uint32(i)
		}
		next := uint32(os[k])
		a[k] = make([]uint32, ns[k])
		for i := range a[k] {
			if j, ok := old[text(nd, refKind(k), uint32(i))]; ok {
				a[k][i] = j
			} else {
				a[k][i] = next
				next++
			}
		}
	}
	return a
}

func (d *dex) program(a *adjust) []byte {
	type item struct {
		key  uint32
		code []uint16
	}
	var items []item
	for _, c := range d.codes {
		items = append(items, item{a[refMethod][c.method], c.insns})
	}
	slices.SortStableFunc(items, func(x, y item) int { return int(x.key) - int(y.key) })
	var out []byte
	put := func(u []uint16) {
		for _, x := range u {
			out = binary.LittleEndian.AppendUint16(out, x)
		}
	}
	for _, it := range items {
		u := it.code
		for at := 0; at < len(u); {
			if n := payloadUnits(u[at:]); n > 0 {
				put(u[at : at+n])
				at += n
				continue
			}
			in, ok := decode(u[at:])
			if !ok {
				put(u[at : at+1])
				at++
				continue
			}
			n := formatUnits[ops[in.op].fmt]
			o := ops[in.op]
			if o.ref == refNone {
				put(u[at : at+n])
				at += n
				continue
			}
			z := in
			z.idx, z.idx2 = 0, 0
			e, err := encode(z)
			if err != nil || len(e) != n {
				put(u[at : at+n])
				at += n
				continue
			}
			put(e)
			out = binary.LittleEndian.AppendUint32(out, a[o.ref][in.idx])
			if o.ref2 != 0 {
				out = binary.LittleEndian.AppendUint32(out, a[o.ref2][in.idx2])
			}
			at += n
		}
	}
	return out
}

// table is what inverting the adjustment needs: per kind, each new index's adjusted index as
// a zigzag varint of its difference from the one before.
func (a *adjust) table() []byte {
	var out []byte
	for _, m := range a {
		out = binary.AppendUvarint(out, uint64(len(m)))
		prev := int64(-1)
		for _, v := range m {
			out = binary.AppendVarint(out, int64(v)-prev-1)
			prev = int64(v)
		}
	}
	return out
}

// unprogram is program's inverse, given the file's own code item lengths: it checks that the
// program and table rebuild every code item.
func (d *dex) unprogram(a *adjust, prog []byte) bool {
	inv := [refHandle + 1]map[uint32]uint32{}
	for k, m := range a {
		inv[k] = make(map[uint32]uint32, len(m))
		for i, v := range m {
			inv[k][v] = uint32(i)
		}
	}
	codes := slices.Clone(d.codes)
	slices.SortStableFunc(codes, func(x, y code) int { return int(a[refMethod][x.method]) - int(a[refMethod][y.method]) })
	p := 0
	for _, c := range codes {
		n := len(c.insns)
		u := make([]uint16, 0, n)
		for len(u) < n {
			rest := make([]uint16, 0, n-len(u))
			for q := p; q+1 < len(prog) && len(rest) < n-len(u); q += 2 {
				rest = append(rest, binary.LittleEndian.Uint16(prog[q:]))
			}
			if k := payloadUnits(rest); k > 0 {
				for range k {
					u = append(u, binary.LittleEndian.Uint16(prog[p:]))
					p += 2
				}
				continue
			}
			in, ok := decode(rest)
			if !ok || ops[in.op].ref == refNone {
				k := 1
				if ok {
					k = formatUnits[ops[in.op].fmt]
				}
				u = append(u, rest[:k]...)
				p += 2 * k
				continue
			}
			o := ops[in.op]
			p += 2 * formatUnits[o.fmt]
			in.idx = inv[o.ref][binary.LittleEndian.Uint32(prog[p:])]
			p += 4
			if o.ref2 != 0 {
				in.idx2 = inv[o.ref2][binary.LittleEndian.Uint32(prog[p:])]
				p += 4
			}
			e, err := encode(in)
			if err != nil {
				return false
			}
			u = append(u, e...)
		}
		if !slices.Equal(u, c.insns) {
			return false
		}
	}
	return p == len(prog)
}
