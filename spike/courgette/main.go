// courgette measures Courgette's idea on this project's differ: replace every branch target in
// an executable with an index into a table of labels, number the new binary's labels to match
// the old one's ("adjustment"), and delta the two encoded programs instead of the binaries.
// Only AArch64 ELF (B and BL, 26-bit pc-relative words in executable sections) so far.
//
// For each pair it prints hdiffpatch's delta of the plain binaries and of the encoded programs
// (labels numbered by address rank, and adjusted), and checks that assembling each program
// gives the binary back byte for byte.
//
//	go run ./spike/courgette OLD NEW [OLD NEW ...]
package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"os"
	"slices"
	"sort"
	"time"

	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
)

const (
	opMask = 0xFC000000 // B is 0x14000000, BL is 0x94000000
	immMsk = 0x03FFFFFF
)

func isBranch(w uint32) bool { return w&opMask == 0x14000000 || w&opMask == 0x94000000 }

// site is a branch word: its file offset, its address, and the address it targets.
type site struct {
	off    int
	pc     uint64
	target uint64
}

type region struct {
	off, size int
	addr      uint64
}

// regions lists the executable sections of an ELF image, from its headers.
func regions(bin []byte) ([]region, error) {
	f, err := elf.NewFile(bytes.NewReader(bin))
	if err != nil {
		return nil, err
	}
	if f.Machine != elf.EM_AARCH64 {
		return nil, fmt.Errorf("machine %v: only AArch64 so far", f.Machine)
	}
	var rs []region
	for _, s := range f.Sections {
		if s.Type == elf.SHT_PROGBITS && s.Flags&elf.SHF_EXECINSTR != 0 {
			rs = append(rs, region{int(s.Offset), int(s.Size), s.Addr})
		}
	}
	return rs, nil
}

// scan finds every word that decodes as B or BL. On a masked image the targets are zero.
func scan(bin []byte, rs []region) []site {
	var out []site
	for _, r := range rs {
		for o := r.off; o+4 <= r.off+r.size; o += 4 {
			w := binary.LittleEndian.Uint32(bin[o:])
			if !isBranch(w) {
				continue
			}
			imm := int64(int32(w<<6) >> 6)
			pc := r.addr + uint64(o-r.off)
			out = append(out, site{o, pc, pc + uint64(imm*4)})
		}
	}
	return out
}

func mask(bin []byte, sites []site) []byte {
	m := slices.Clone(bin)
	for _, s := range sites {
		w := binary.LittleEndian.Uint32(m[s.off:])
		binary.LittleEndian.PutUint32(m[s.off:], w&^immMsk)
	}
	return m
}

// program is an executable as Courgette encodes it: the image with branch immediates zeroed,
// each site's label index, and the labels' addresses by index.
type program struct {
	image  []byte
	sites  []site
	index  []uint32 // per site
	labels []uint64 // address by index; an index no site uses repeats its predecessor's address
}

func (p *program) bytes() []byte {
	var b bytes.Buffer
	b.Write(p.image)
	for _, i := range p.index {
		b.Write(binary.LittleEndian.AppendUint32(nil, i))
	}
	tab := 0
	prev := uint64(0)
	var tb []byte
	for _, a := range p.labels {
		tb = binary.AppendVarint(tb, int64(a-prev))
		prev = a
		tab++
	}
	b.Write(tb)
	var t [32]byte
	binary.LittleEndian.PutUint64(t[0:], uint64(len(p.image)))
	binary.LittleEndian.PutUint64(t[8:], uint64(len(p.index)))
	binary.LittleEndian.PutUint64(t[16:], uint64(tab))
	binary.LittleEndian.PutUint64(t[24:], uint64(len(tb)))
	b.Write(t[:])
	return b.Bytes()
}

// assemble is the inverse: the binary a program encodes.
func assemble(prog []byte) ([]byte, error) {
	if len(prog) < 32 {
		return nil, fmt.Errorf("short")
	}
	t := prog[len(prog)-32:]
	n := int(binary.LittleEndian.Uint64(t[0:]))
	ns := int(binary.LittleEndian.Uint64(t[8:]))
	nl := int(binary.LittleEndian.Uint64(t[16:]))
	tl := int(binary.LittleEndian.Uint64(t[24:]))
	img := slices.Clone(prog[:n])
	idx := prog[n : n+4*ns]
	tb := prog[n+4*ns : n+4*ns+tl]
	labels := make([]uint64, nl)
	prev := uint64(0)
	for i := range labels {
		d, k := binary.Varint(tb)
		tb = tb[k:]
		prev += uint64(d)
		labels[i] = prev
	}
	rs, err := regions(img)
	if err != nil {
		return nil, err
	}
	sites := scan(img, rs)
	if len(sites) != ns {
		return nil, fmt.Errorf("sites %d, want %d", len(sites), ns)
	}
	for i, s := range sites {
		l := labels[binary.LittleEndian.Uint32(idx[4*i:])]
		imm := (int64(l) - int64(s.pc)) / 4
		w := binary.LittleEndian.Uint32(img[s.off:])
		binary.LittleEndian.PutUint32(img[s.off:], w|uint32(imm)&immMsk)
	}
	return img, nil
}

func uniqueSorted(sites []site) []uint64 {
	m := map[uint64]bool{}
	for _, s := range sites {
		m[s.target] = true
	}
	out := make([]uint64, 0, len(m))
	for a := range m {
		out = append(out, a)
	}
	slices.Sort(out)
	return out
}

// plain numbers labels by address rank.
func plain(bin []byte, rs []region) (*program, []byte) {
	sites := scan(bin, rs)
	labels := uniqueSorted(sites)
	rank := make(map[uint64]uint32, len(labels))
	for i, a := range labels {
		rank[a] = uint32(i)
	}
	p := &program{image: mask(bin, sites), sites: sites, labels: labels}
	for _, s := range sites {
		p.index = append(p.index, rank[s.target])
	}
	return p, p.bytes()
}

// context keys a site by the masked words around it, so the same call in two releases
// matches whatever its target.
func context(bin []byte, rs []region, s site) uint64 {
	h := fnv.New64a()
	for d := -2; d <= 2; d++ {
		o := s.off + 4*d
		var w uint32
		if o >= 0 && o+4 <= len(bin) {
			w = binary.LittleEndian.Uint32(bin[o:])
			if isBranch(w) {
				w &^= immMsk
			}
		}
		binary.Write(h, binary.LittleEndian, w)
	}
	return h.Sum64()
}

// align pairs old sites with new ones: sites whose context is unique in both, kept in order
// (longest increasing subsequence), then the sites between two anchors one for one when
// their counts agree.
func align(oldBin []byte, oldSites []site, newBin []byte, newSites []site, rsO, rsN []region) [][2]int {
	ko := map[uint64][]int{}
	for i, s := range oldSites {
		k := context(oldBin, rsO, s)
		ko[k] = append(ko[k], i)
	}
	kn := map[uint64][]int{}
	for i, s := range newSites {
		k := context(newBin, rsN, s)
		kn[k] = append(kn[k], i)
	}
	var cand [][2]int
	for k, a := range ko {
		if b, ok := kn[k]; ok && len(a) == 1 && len(b) == 1 {
			cand = append(cand, [2]int{a[0], b[0]})
		}
	}
	sort.Slice(cand, func(i, j int) bool { return cand[i][0] < cand[j][0] })
	// longest increasing subsequence on the new index
	tails := []int{}
	prev := make([]int, len(cand))
	pos := make([]int, 0)
	for i, c := range cand {
		j := sort.Search(len(tails), func(j int) bool { return cand[tails[j]][1] >= c[1] })
		if j > 0 {
			prev[i] = tails[j-1]
		} else {
			prev[i] = -1
		}
		if j == len(tails) {
			tails = append(tails, i)
		} else {
			tails[j] = i
		}
		_ = pos
	}
	var anchors [][2]int
	if len(tails) > 0 {
		for i := tails[len(tails)-1]; i >= 0; i = prev[i] {
			anchors = append(anchors, cand[i])
		}
		slices.Reverse(anchors)
	}
	pairs := slices.Clone(anchors)
	prevA := [2]int{-1, -1}
	fill := func(a, b [2]int) {
		if b[0]-a[0] == b[1]-a[1] {
			for d := 1; d < b[0]-a[0]; d++ {
				pairs = append(pairs, [2]int{a[0] + d, a[1] + d})
			}
		}
	}
	for _, a := range anchors {
		fill(prevA, a)
		prevA = a
	}
	fill(prevA, [2]int{len(oldSites), len(newSites)})
	return pairs
}

// adjusted numbers the new binary's labels from the old one's: a label that the aligned sites
// pair with an old label takes its index; the others take an index no pair claims, in address
// order, or a new one past the end.
func adjusted(oldBin []byte, oldSites []site, newBin []byte, rsO, rsN []region) (*program, []byte, int, int) {
	newSites := scan(newBin, rsN)
	oldLabels := uniqueSorted(oldSites)
	newLabels := uniqueSorted(newSites)
	oldRank := make(map[uint64]int, len(oldLabels))
	for i, a := range oldLabels {
		oldRank[a] = i
	}
	pairs := align(oldBin, oldSites, newBin, newSites, rsO, rsN)
	type pr struct{ o, n uint64 }
	votes := map[pr]int{}
	for _, p := range pairs {
		votes[pr{oldSites[p[0]].target, newSites[p[1]].target}]++
	}
	type vote struct {
		pr
		c int
	}
	var vs []vote
	for p, c := range votes {
		vs = append(vs, vote{p, c})
	}
	sort.Slice(vs, func(i, j int) bool {
		if vs[i].c != vs[j].c {
			return vs[i].c > vs[j].c
		}
		if vs[i].o != vs[j].o {
			return vs[i].o < vs[j].o
		}
		return vs[i].n < vs[j].n
	})
	idxOf := map[uint64]int{}
	taken := make([]bool, len(oldLabels))
	for _, v := range vs {
		if _, ok := idxOf[v.n]; ok {
			continue
		}
		r := oldRank[v.o]
		if taken[r] {
			continue
		}
		taken[r] = true
		idxOf[v.n] = r
	}
	paired := len(idxOf)
	// the rest in address order take the next free index after the last one assigned
	next := len(oldLabels)
	last := -1
	for _, a := range newLabels {
		if i, ok := idxOf[a]; ok {
			last = i
			continue
		}
		j := last + 1
		for j < len(oldLabels) && taken[j] {
			j++
		}
		// only a free index before the next paired label keeps the order
		if j < len(oldLabels) {
			taken[j] = true
			idxOf[a] = j
			last = j
		} else {
			idxOf[a] = next
			next++
		}
	}
	labels := make([]uint64, next)
	have := make([]bool, next)
	for a, i := range idxOf {
		labels[i] = a
		have[i] = true
	}
	for i := range labels {
		if !have[i] && i > 0 {
			labels[i] = labels[i-1]
		}
	}
	p := &program{image: mask(newBin, newSites), sites: newSites, labels: labels}
	for _, s := range newSites {
		p.index = append(p.index, uint32(idxOf[s.target]))
	}
	return p, p.bytes(), paired, len(newLabels)
}

func delta(old, new []byte) (int, time.Duration, error) {
	t := time.Now()
	d, err := hdiffpatch.Diff(old, new, 0)
	return len(d), time.Since(t), err
}

// sections prints, per ELF section, the delta of the new one against the old one of that name.
func sections(oldBin, newBin []byte) error {
	fo, err := elf.NewFile(bytes.NewReader(oldBin))
	if err != nil {
		return err
	}
	fn, err := elf.NewFile(bytes.NewReader(newBin))
	if err != nil {
		return err
	}
	for _, sn := range fn.Sections {
		so := fo.Section(sn.Name)
		if so == nil || sn.Type == elf.SHT_NOBITS || sn.Size < 1<<20 {
			continue
		}
		a, _ := so.Data()
		b, _ := sn.Data()
		n, _, err := delta(a, b)
		if err != nil {
			return err
		}
		diff := 0
		for i := 0; i < min(len(a), len(b)); i++ {
			if a[i] != b[i] {
				diff++
			}
		}
		fmt.Printf("  section %-14s %9d -> %9d bytes, %9d differ in place, delta %8d\n", sn.Name, len(a), len(b), diff, n)
	}
	return nil
}

func run(oldPath, newPath string) error {
	oldBin, err := os.ReadFile(oldPath)
	if err != nil {
		return err
	}
	newBin, err := os.ReadFile(newPath)
	if err != nil {
		return err
	}
	rsO, err := regions(oldBin)
	if err != nil {
		return err
	}
	rsN, err := regions(newBin)
	if err != nil {
		return err
	}
	fmt.Printf("%s -> %s: %d -> %d bytes\n", oldPath, newPath, len(oldBin), len(newBin))
	t := time.Now()
	po, oldProg := plain(oldBin, rsO)
	pn, newPlain := plain(newBin, rsN)
	fmt.Printf("  disassemble both: %v; %d and %d sites, %d and %d labels\n", time.Since(t).Round(time.Millisecond), len(po.sites), len(pn.sites), len(po.labels), len(pn.labels))
	t = time.Now()
	pa, newAdj, paired, nl := adjusted(oldBin, po.sites, newBin, rsO, rsN)
	fmt.Printf("  adjust: %v; %d of %d new labels take an old one's index (table %d entries)\n", time.Since(t).Round(time.Millisecond), paired, nl, len(pa.labels))
	for _, c := range []struct {
		name string
		prog []byte
		bin  []byte
	}{{"plain", newPlain, newBin}, {"adjusted", newAdj, newBin}, {"old", oldProg, oldBin}} {
		got, err := assemble(c.prog)
		if err != nil || !bytes.Equal(got, c.bin) {
			return fmt.Errorf("%s program does not assemble to its binary (%v)", c.name, err)
		}
	}
	if err := sections(oldBin, newBin); err != nil {
		return err
	}
	whole, dt, err := delta(oldBin, newBin)
	if err != nil {
		return err
	}
	fmt.Printf("  binaries:              %9d (%v)\n", whole, dt.Round(10*time.Millisecond))
	for _, c := range []struct {
		name string
		prog []byte
	}{{"programs, ranked labels:", newPlain}, {"programs, adjusted:      ", newAdj}} {
		n, dt, err := delta(oldProg, c.prog)
		if err != nil {
			return err
		}
		fmt.Printf("  %s %9d (%v)  %.2fx\n", c.name, n, dt.Round(10*time.Millisecond), float64(whole)/float64(n))
	}
	_ = pa
	return textOnly(oldBin, newBin, rsO, rsN)
}

// textOnly repeats the comparison on the executable sections alone, concatenated, which a
// whole-file delta may be handicapped against (see the section deltas above).
func textOnly(oldBin, newBin []byte, rsO, rsN []region) error {
	cut := func(bin []byte, rs []region) ([]byte, []region) {
		var out []byte
		var nrs []region
		for _, r := range rs {
			nrs = append(nrs, region{len(out), r.size, r.addr})
			out = append(out, bin[r.off:r.off+r.size]...)
		}
		return out, nrs
	}
	ot, ors := cut(oldBin, rsO)
	nt, nrs := cut(newBin, rsN)
	whole, _, err := delta(ot, nt)
	if err != nil {
		return err
	}
	po, oldProg := plain(ot, ors)
	_, newPlain := plain(nt, nrs)
	_, newAdj, _, _ := adjusted(ot, po.sites, nt, ors, nrs)
	fmt.Printf("  executable sections alone (%d -> %d bytes): plain %d", len(ot), len(nt), whole)
	for _, c := range []struct {
		name string
		prog []byte
	}{{"ranked", newPlain}, {"adjusted", newAdj}} {
		n, _, err := delta(oldProg, c.prog)
		if err != nil {
			return err
		}
		fmt.Printf(", %s %d (%.2fx)", c.name, n, float64(whole)/float64(n))
	}
	fmt.Println()
	return nil
}

func main() {
	if len(os.Args) < 3 || len(os.Args)%2 != 1 {
		fmt.Fprintln(os.Stderr, "usage: courgette OLD NEW [OLD NEW ...]")
		os.Exit(2)
	}
	for i := 1; i+1 < len(os.Args); i += 2 {
		if err := run(os.Args[i], os.Args[i+1]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
