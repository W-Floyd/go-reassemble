// courgette measures Courgette's and Zucchini's idea on this project's differ: replace every
// branch target in an executable with an index into a table of labels, number the new
// binary's labels to match the old one's ("adjustment"), and delta the two encoded programs
// instead of the binaries. AArch64 ELF only: B/BL (26 bits), B.cond and CBZ/CBNZ (19), TBZ/TBNZ
// (14), pc-relative words in executable sections.
//
// Two ways to pair old and new branch sites, hence labels:
//   - context: sites whose five surrounding words (branches masked) are unique in both.
//   - equivalence: Zucchini's. Find similar regions of old and new by matching their token
//     streams (each branch a token carrying its label), pair the sites inside them at the same
//     local offset, label the pairs, and search again with the labels.
//
// For each pair it prints hdiffpatch's delta of the plain binaries, of the executable sections
// alone, and of the encoded programs, and checks that assembling each program gives the binary
// back byte for byte.
//
//	go run ./spike/courgette [-raw32] [-26] [-near BYTES] OLD NEW [OLD NEW ...]    # -26: B/BL only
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
	"strconv"
	"time"

	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
)

// kind is a branch encoding: a word is one when w&mask == pat; its displacement is the
// signed field of bits at shift, in words.
type kind struct {
	mask, pat   uint32
	shift, bits uint
}

var allKinds = []kind{
	{0x7C000000, 0x14000000, 0, 26}, // B, BL
	{0xFF000010, 0x54000000, 5, 19}, // B.cond
	{0x7E000000, 0x34000000, 5, 19}, // CBZ, CBNZ
	{0x7E000000, 0x36000000, 5, 14}, // TBZ, TBNZ
}

var kinds = allKinds

// raw32 is the branch of 32-bit ARM code: B and BL, always executed (the condition field
// 0xE: any condition matches one word in eight of data), a 24-bit word displacement. -raw32
// reads the whole file as code, as a decompressed kernel is.
var raw32 = []kind{{0xFE000000, 0xEA000000, 0, 24}}

var rawMode bool

func (k kind) field() uint32 { return (1<<k.bits - 1) << k.shift }

func kindOf(w uint32) int {
	for i, k := range kinds {
		if w&k.mask == k.pat {
			return i
		}
	}
	return -1
}

// site is a branch word: its file offset, kind, address, and the address it targets.
type site struct {
	off    int
	kind   int
	pc     uint64
	target uint64
}

type region struct {
	off, size int
	addr      uint64
}

// regions lists the executable sections of an ELF image, from its headers.
func regions(bin []byte) ([]region, error) {
	if rawMode {
		n := len(bin) &^ 3
		if v, err := strconv.Atoi(os.Getenv("RAWLIMIT")); err == nil && v < n {
			n = v
		}
		return []region{{0, n, 0}}, nil
	}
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

// near is the displacement, in bytes, up to which a branch keeps its bytes as they are: its
// target moves with it, so the displacement is the same in the next release. 0 encodes every
// branch. A zero displacement is always encoded, so that a masked image says which words are
// sites: those whose field is zero.
var near int64

// scan finds the branches to encode. With masked, bin is an encoded image, whose sites are the
// branch words with a zero field, their targets all their own.
func scan(bin []byte, rs []region, masked bool) []site {
	var out []site
	for _, r := range rs {
		for o := r.off; o+4 <= r.off+r.size; o += 4 {
			w := binary.LittleEndian.Uint32(bin[o:])
			ki := kindOf(w)
			if ki < 0 {
				continue
			}
			k := kinds[ki]
			imm := int64(int32((w>>k.shift)<<(32-k.bits)) >> (32 - k.bits))
			if masked && w&k.field() != 0 || !masked && imm != 0 && abs(imm*4) <= near {
				continue
			}
			pc := r.addr + uint64(o-r.off)
			out = append(out, site{o, ki, pc, pc + uint64(imm*4)})
		}
	}
	return out
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

func mask(bin []byte, sites []site) []byte {
	m := slices.Clone(bin)
	for _, s := range sites {
		w := binary.LittleEndian.Uint32(m[s.off:])
		binary.LittleEndian.PutUint32(m[s.off:], w&^kinds[s.kind].field())
	}
	return m
}

// program is an executable as Courgette encodes it: the image with branch displacements
// zeroed, each site's label index, and the labels' addresses by index.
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
	prev := uint64(0)
	var tb []byte
	for _, a := range p.labels {
		tb = binary.AppendVarint(tb, int64(a-prev))
		prev = a
	}
	b.Write(tb)
	var t [32]byte
	binary.LittleEndian.PutUint64(t[0:], uint64(len(p.image)))
	binary.LittleEndian.PutUint64(t[8:], uint64(len(p.index)))
	binary.LittleEndian.PutUint64(t[16:], uint64(len(p.labels)))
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
	sites := scan(img, rs, true)
	if len(sites) != ns {
		return nil, fmt.Errorf("sites %d, want %d", len(sites), ns)
	}
	for i, s := range sites {
		l := labels[binary.LittleEndian.Uint32(idx[4*i:])]
		k := kinds[s.kind]
		imm := (int64(l) - int64(s.pc)) / 4
		w := binary.LittleEndian.Uint32(img[s.off:])
		binary.LittleEndian.PutUint32(img[s.off:], w|(uint32(imm)<<k.shift)&k.field())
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
	sites := scan(bin, rs, false)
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

// pair says old site o and new site n are the same reference, with weight w.
type pair struct{ o, n, w int }

// context keys a site by the masked words around it, so the same call in two releases
// matches whatever its target.
func context(bin []byte, s site) uint64 {
	h := fnv.New64a()
	for d := -2; d <= 2; d++ {
		o := s.off + 4*d
		var w uint32
		if o >= 0 && o+4 <= len(bin) {
			w = binary.LittleEndian.Uint32(bin[o:])
			if ki := kindOf(w); ki >= 0 {
				w &^= kinds[ki].field()
			}
		}
		binary.Write(h, binary.LittleEndian, w)
	}
	return h.Sum64()
}

// alignContext pairs sites whose context is unique in both, kept in order (longest
// increasing subsequence), then the sites between two anchors one for one when their counts
// agree.
func alignContext(oldBin []byte, oldSites []site, newBin []byte, newSites []site) []pair {
	ko := map[uint64][]int{}
	for i, s := range oldSites {
		k := context(oldBin, s)
		ko[k] = append(ko[k], i)
	}
	kn := map[uint64][]int{}
	for i, s := range newSites {
		k := context(newBin, s)
		kn[k] = append(kn[k], i)
	}
	var cand [][2]int
	for k, a := range ko {
		if b, ok := kn[k]; ok && len(a) == 1 && len(b) == 1 {
			cand = append(cand, [2]int{a[0], b[0]})
		}
	}
	sort.Slice(cand, func(i, j int) bool { return cand[i][0] < cand[j][0] })
	var tails []int
	prev := make([]int, len(cand))
	for i, c := range cand {
		j := sort.Search(len(tails), func(j int) bool { return cand[tails[j]][1] >= c[1] })
		prev[i] = -1
		if j > 0 {
			prev[i] = tails[j-1]
		}
		if j == len(tails) {
			tails = append(tails, i)
		} else {
			tails[j] = i
		}
	}
	var anchors [][2]int
	if len(tails) > 0 {
		for i := tails[len(tails)-1]; i >= 0; i = prev[i] {
			anchors = append(anchors, cand[i])
		}
		slices.Reverse(anchors)
	}
	var pairs []pair
	for _, a := range anchors {
		pairs = append(pairs, pair{a[0], a[1], 1})
	}
	fill := func(a, b [2]int) {
		if b[0]-a[0] == b[1]-a[1] {
			for d := 1; d < b[0]-a[0]; d++ {
				pairs = append(pairs, pair{a[0] + d, a[1] + d, 1})
			}
		}
	}
	prevA := [2]int{-1, -1}
	for _, a := range anchors {
		fill(prevA, a)
		prevA = a
	}
	fill(prevA, [2]int{len(oldSites), len(newSites)})
	return pairs
}

// view is an image's encoded view: a token per word, a branch's carrying its target's label.
type view struct {
	tok       []uint64
	siteOfTok []int32
}

func makeView(bin []byte, rs []region, sites []site, lab map[uint64]uint32) view {
	var v view
	j := 0
	for _, r := range rs {
		for o := r.off; o+4 <= r.off+r.size; o += 4 {
			w := binary.LittleEndian.Uint32(bin[o:])
			if j < len(sites) && sites[j].off == o {
				s := sites[j]
				v.tok = append(v.tok, uint64(w&^kinds[s.kind].field())|uint64(lab[s.target])<<32)
				v.siteOfTok = append(v.siteOfTok, int32(j))
				j++
			} else {
				v.tok = append(v.tok, uint64(w))
				v.siteOfTok = append(v.siteOfTok, -1)
			}
		}
	}
	return v
}

// eq is a region of the new view that resembles one of the old, from token src to dst.
type eq struct{ src, dst, n int }

const (
	seedLen   = 12
	missPts   = 2
	dropLimit = 32
	backLimit = 1 << 14
)

func seedHash(t []uint64) uint64 {
	h := uint64(14695981039346656037)
	for _, x := range t {
		h = (h ^ x) * 1099511628211
		h ^= h >> 29
	}
	return h
}

// extend walks from (o, n) in direction d while the tokens mostly agree, and says how far the
// best-scoring prefix reaches and what it scored.
func extend(ot, nt []uint64, o, n, d, limit int) (length, best int) {
	s := 0
	for j := 0; j < limit; j++ {
		po, pn := o+d*j, n+d*j
		if po < 0 || pn < 0 || po >= len(ot) || pn >= len(nt) {
			break
		}
		if ot[po] == nt[pn] {
			s++
			if s > best {
				best, length = s, j+1
			}
		} else {
			s -= missPts
			if s <= best-dropLimit || s < -dropLimit {
				break
			}
		}
	}
	return length, best
}

// findEquivalences greedily covers the new view, in order, with the old regions it matches
// best: seeds of seedLen equal tokens (the first and last of each in old), extended both ways
// through small differences.
func findEquivalences(old, new view) []eq {
	index := make(map[uint64][2]int32, len(old.tok))
	for p := 0; p+seedLen <= len(old.tok); p++ {
		h := seedHash(old.tok[p : p+seedLen])
		if e, ok := index[h]; ok {
			e[1] = int32(p)
			index[h] = e
		} else {
			index[h] = [2]int32{int32(p), int32(p)}
		}
	}
	var out []eq
	end := 0
	for i := 0; i+seedLen <= len(new.tok); {
		e, ok := index[seedHash(new.tok[i:i+seedLen])]
		if !ok {
			i++
			continue
		}
		bestScore := 0
		var best eq
		for _, p := range [2]int32{e[0], e[1]} {
			if !slices.Equal(old.tok[p:int(p)+seedLen], new.tok[i:i+seedLen]) {
				continue
			}
			fl, fs := extend(old.tok, new.tok, int(p), i, 1, len(new.tok))
			bl, bs := extend(old.tok, new.tok, int(p)-1, i-1, -1, min(backLimit, i-end))
			if fl < seedLen {
				continue
			}
			if sc := fs + bs; sc > bestScore {
				bestScore = sc
				best = eq{int(p) - bl, i - bl, fl + bl}
			}
		}
		if bestScore == 0 {
			i++
			continue
		}
		out = append(out, best)
		end = best.dst + best.n
		i = end
	}
	return out
}

// pairsOf pairs the sites inside each equivalence at the same local offset.
func pairsOf(eqs []eq, old, new view) []pair {
	var ps []pair
	for _, e := range eqs {
		for t := e.dst; t < e.dst+e.n; t++ {
			ns := new.siteOfTok[t]
			if ns < 0 {
				continue
			}
			if os := old.siteOfTok[e.src+t-e.dst]; os >= 0 {
				ps = append(ps, pair{int(os), int(ns), e.n})
			}
		}
	}
	return ps
}

// strong turns pairs into labels: each target pair at its best weight, matched one to one by
// weight, those that reach min.
func strong(ps []pair, oldSites, newSites []site, min int) (oldLab, newLab map[uint64]uint32) {
	type key struct{ o, n uint64 }
	best := map[key]int{}
	for _, p := range ps {
		k := key{oldSites[p.o].target, newSites[p.n].target}
		best[k] = max(best[k], p.w)
	}
	type kw struct {
		key
		w int
	}
	var all []kw
	for k, w := range best {
		if w >= min {
			all = append(all, kw{k, w})
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].w != all[j].w {
			return all[i].w > all[j].w
		}
		if all[i].o != all[j].o {
			return all[i].o < all[j].o
		}
		return all[i].n < all[j].n
	})
	oldLab, newLab = map[uint64]uint32{}, map[uint64]uint32{}
	next := uint32(1)
	for _, a := range all {
		if oldLab[a.o] != 0 || newLab[a.n] != 0 {
			continue
		}
		oldLab[a.o], newLab[a.n] = next, next
		next++
	}
	return
}

const (
	equivIterations = 2
	minLabelWeight  = 64
)

// alignEquivalence is Zucchini's loop: equivalences from the views with no labels, labels from
// the pairs they give, equivalences again from the views with those labels.
func alignEquivalence(oldBin []byte, oldSites []site, rsO []region, newBin []byte, newSites []site, rsN []region) []pair {
	var oldLab, newLab map[uint64]uint32
	var ps []pair
	for it := 0; it < equivIterations; it++ {
		ov := makeView(oldBin, rsO, oldSites, oldLab)
		nv := makeView(newBin, rsN, newSites, newLab)
		ps = pairsOf(findEquivalences(ov, nv), ov, nv)
		if it+1 < equivIterations {
			oldLab, newLab = strong(ps, oldSites, newSites, minLabelWeight)
		}
	}
	return ps
}

// adjusted numbers the new binary's labels from the old one's: a label that the pairs match
// with an old label takes its index; the others take an index no pair claims, in address
// order, or a new one past the end.
func adjusted(oldSites []site, newBin []byte, rsN []region, pairs []pair) (*program, []byte, int, int) {
	newSites := scan(newBin, rsN, false)
	oldLabels := uniqueSorted(oldSites)
	newLabels := uniqueSorted(newSites)
	oldRank := make(map[uint64]int, len(oldLabels))
	for i, a := range oldLabels {
		oldRank[a] = i
	}
	type pr struct{ o, n uint64 }
	votes := map[pr]int{}
	for _, p := range pairs {
		votes[pr{oldSites[p.o].target, newSites[p.n].target}] += p.w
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

// sections prints, per large ELF section, the delta of the new one against the old one of that name.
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
		fmt.Printf("  section %-14s %9d -> %9d bytes, delta %8d\n", sn.Name, len(a), len(b), n)
	}
	return nil
}

// encoding is the new program under one way of numbering its labels.
type encoding struct {
	name string
	prog []byte
}

func encodings(oldBin []byte, po *program, rsO []region, newBin []byte, rsN []region, verbose bool) []encoding {
	_, ranked := plain(newBin, rsN)
	newSites := scan(newBin, rsN, false)
	out := []encoding{{"ranked labels", ranked}}
	for _, m := range []struct {
		name  string
		align func() []pair
	}{
		{"adjusted, context", func() []pair { return alignContext(oldBin, po.sites, newBin, newSites) }},
		{"adjusted, equivalences", func() []pair { return alignEquivalence(oldBin, po.sites, rsO, newBin, newSites, rsN) }},
	} {
		t := time.Now()
		ps := m.align()
		_, prog, paired, nl := adjusted(po.sites, newBin, rsN, ps)
		if verbose {
			fmt.Printf("  %s: %v; %d site pairs, %d of %d new labels take an old one's index\n", m.name, time.Since(t).Round(time.Millisecond), len(ps), paired, nl)
		}
		out = append(out, encoding{m.name, prog})
	}
	return out
}

func report(whole int, oldProg []byte, encs []encoding) error {
	for _, e := range encs {
		n, dt, err := delta(oldProg, e.prog)
		if err != nil {
			return err
		}
		fmt.Printf("  %-24s %9d (%v)  %.2fx\n", e.name, n, dt.Round(10*time.Millisecond), float64(whole)/float64(n))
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
	po, oldProg := plain(oldBin, rsO)
	pn, _ := plain(newBin, rsN)
	fmt.Printf("  %d and %d sites, %d and %d labels\n", len(po.sites), len(pn.sites), len(po.labels), len(pn.labels))
	if !rawMode {
		if err := sections(oldBin, newBin); err != nil {
			return err
		}
	}
	encs := encodings(oldBin, po, rsO, newBin, rsN, true)
	for _, e := range append([]encoding{{"old", oldProg}}, encs...) {
		bin := newBin
		if e.name == "old" {
			bin = oldBin
		}
		got, err := assemble(e.prog)
		if err != nil || !bytes.Equal(got, bin) {
			return fmt.Errorf("%s program does not assemble to its binary (%v)", e.name, err)
		}
	}
	whole, dt, err := delta(oldBin, newBin)
	if err != nil {
		return err
	}
	fmt.Printf("  binaries:                %9d (%v)\n", whole, dt.Round(10*time.Millisecond))
	if err := report(whole, oldProg, encs); err != nil {
		return err
	}
	if rawMode {
		return nil
	}
	return textOnly(oldBin, newBin, rsO, rsN)
}

// textOnly repeats the comparison on the executable sections alone, concatenated, which a
// whole-file delta is handicapped against (see the section deltas above).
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
	fmt.Printf("  executable sections alone (%d -> %d bytes), plain delta %d:\n", len(ot), len(nt), whole)
	return report(whole, oldProg, encodings(ot, po, ors, nt, nrs, false))
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "-raw32" {
		kinds, rawMode = raw32, true
		args = args[1:]
	}
	if len(args) > 0 && args[0] == "-26" {
		kinds = allKinds[:1]
		args = args[1:]
	}
	if len(args) > 1 && args[0] == "-near" {
		fmt.Sscan(args[1], &near)
		args = args[2:]
	}
	if len(args) < 2 || len(args)%2 != 0 {
		fmt.Fprintln(os.Stderr, "usage: courgette [-raw32] [-26] [-near BYTES] OLD NEW [OLD NEW ...]")
		os.Exit(2)
	}
	for i := 0; i+1 < len(args); i += 2 {
		if err := run(args[i], args[i+1]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
