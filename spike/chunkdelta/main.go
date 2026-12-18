// chunkdelta measures pack's deltas cut into chunks, so a range of a delta-stored object
// builds only the chunks it covers: the object as a splice@1 of hdiffpatch@1 chunk deltas.
// For each base/target pair it compares one delta of the whole target with chunked deltas,
// each chunk diffed against the whole base or against a window of it around the chunk's
// position (scaled by the sizes), whose build then reads only that window, or against the
// base regions a rolling hash matches the chunk's content to, joined (a splice@1 of the
// base, so still read by range), which follows content that moved. Chunks are diffed
// one after another on every thread, or at once on a thread each. Each way runs in a child
// process, so its peak memory is its own.
//
//	go run ./spike/chunkdelta BASE TARGET [BASE TARGET ...]
//	go run ./spike/chunkdelta -keys BASE TARGET  # target anchors whose key the base holds, exact or minhash
//	go run ./spike/chunkdelta -move IN OUT   # OUT: IN with a 4 MiB block moved far, a few bytes edited
package main

import (
	"bytes"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/cespare/xxhash/v2"

	"github.com/W-Floyd/go-reassemble/internal/anchors"
	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
)

func main() {
	args := os.Args[1:]
	if len(args) == 3 && args[0] == "-keys" {
		if err := keyStats(args[1], args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(args) == 3 && args[0] == "-move" {
		if err := move(args[1], args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(args) == 7 && args[0] == "-one" {
		if err := one(args[1], args[2], args[3], atoi(args[4]), atoi(args[5]), args[6] == "parallel"); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(args) == 0 || len(args)%2 != 0 {
		fmt.Fprintln(os.Stderr, "usage: chunkdelta BASE TARGET [BASE TARGET ...]")
		os.Exit(2)
	}
	for i := 0; i < len(args); i += 2 {
		if err := pair(args[i], args[i+1]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		panic(err)
	}
	return n
}

func pair(basePath, targetPath string) error {
	bs, err := os.Stat(basePath)
	if err != nil {
		return err
	}
	ts, err := os.Stat(targetPath)
	if err != nil {
		return err
	}
	fmt.Printf("== %s -> %s: base %.1f MB, target %.1f MB\n", basePath, targetPath, mb(bs.Size()), mb(ts.Size()))
	type way struct {
		name          string
		chunk, margin int
		parallel      bool
	}
	ways := []way{{"whole", 0, -1, false}}
	for _, chunk := range []int{1 << 20, 4 << 20} {
		if int64(chunk) >= ts.Size() {
			continue
		}
		mib := chunk >> 20
		ways = append(ways,
			way{fmt.Sprintf("%d MiB, anchored, parallel", mib), chunk, anchored, true},
			way{fmt.Sprintf("%d MiB, anchors, parallel", mib), chunk, anchored2, true})
	}
	for _, w := range ways {
		mode := "serial"
		if w.parallel {
			mode = "parallel"
		}
		cmd := exec.Command(os.Args[0], "-one", basePath, targetPath, w.name, strconv.Itoa(w.chunk), strconv.Itoa(w.margin), mode)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s: %w", w.name, err)
		}
	}
	return nil
}

// one diffs target in chunks of chunk bytes (0: whole), each against base or, with margin
// >= 0, the base window [c - margin*chunk, c + chunk + margin*chunk) where c is the chunk's
// offset scaled into the base; then builds each chunk from its patch and checks it.
func one(basePath, targetPath, name string, chunk, margin int, parallel bool) error {
	base, err := os.ReadFile(basePath)
	if err != nil {
		return err
	}
	target, err := os.ReadFile(targetPath)
	if err != nil {
		return err
	}
	loaded := maxRSS()
	if chunk == 0 {
		chunk = len(target)
	}
	type piece struct {
		off, end int
		regions  [][2]int // the base ranges the chunk is diffed against, joined
		win      []byte
		patch    []byte
		err      error
	}
	t0 := time.Now()
	var ms []match
	var nb, nt int
	switch margin {
	case matched, anchored, cdc:
		ms = matches(base, target)
	case anchored2:
		ms, nb, nt = anchorMatches(base, target)
	}
	index := time.Since(t0)
	var ps []*piece
	fellBack := 0
	same, alone := 0, 0
	if margin == cdc {
		// Each target chunk against the base chunk holding most of its matches, standing
		// in for pack's signature search; one the base holds as is costs nothing.
		bcuts := cuts(base, chunk)
		held := map[string]bool{}
		for i := range bcuts {
			held[string(base[bstart(bcuts, i):bcuts[i]])] = true
		}
		tcuts := cuts(target, chunk)
		for i := range tcuts {
			off, end := bstart(tcuts, i), tcuts[i]
			if held[string(target[off:end])] {
				same++
				continue
			}
			votes := map[int]int{}
			lo := sort.Search(len(ms), func(i int) bool { return ms[i].t >= off })
			for _, m := range ms[lo:] {
				if m.t >= end {
					break
				}
				votes[sort.SearchInts(bcuts, m.b+1)]++
			}
			p := &piece{off: off, end: end}
			best, n := -1, 0
			for k, v := range votes {
				if v > n || v == n && k < best {
					best, n = k, v
				}
			}
			if best >= 0 {
				p.regions = [][2]int{{bstart(bcuts, best), bcuts[best]}}
				p.win = base[p.regions[0][0]:p.regions[0][1]]
			} else {
				alone++
			}
			ps = append(ps, p)
		}
	}
	for off := 0; margin != cdc && off < len(target); off += chunk {
		p := &piece{off: off, end: min(off+chunk, len(target))}
		window := func(m int) [][2]int {
			c := int(int64(off) * int64(len(base)) / int64(max(len(target), 1)))
			return [][2]int{{max(0, c-m*chunk), min(len(base), c+chunk+m*chunk)}}
		}
		switch {
		case margin == anchored || margin == anchored2:
			if p.regions = anchoredRegions(ms, p.off, p.end, chunk, len(base)); p.regions == nil {
				p.regions = window(1)
				fellBack++
			}
		case margin == matched:
			if p.regions = regionsOf(ms, p.off, p.end, len(base)); p.regions == nil {
				p.regions = window(1)
				fellBack++
			}
		case margin >= 0:
			p.regions = window(margin)
		default:
			p.regions = [][2]int{{0, len(base)}}
		}
		if len(p.regions) == 1 {
			p.win = base[p.regions[0][0]:p.regions[0][1]]
		} else {
			for _, r := range p.regions {
				p.win = append(p.win, base[r[0]:r[1]]...)
			}
		}
		ps = append(ps, p)
	}
	diff := func(p *piece, threads int) {
		p.patch, p.err = hdiffpatch.Diff(p.win, target[p.off:p.end], threads)
	}
	t0 = time.Now()
	if parallel {
		var wg sync.WaitGroup
		next := make(chan *piece)
		for range runtime.NumCPU() {
			wg.Go(func() {
				for p := range next {
					diff(p, 1)
				}
			})
		}
		for _, p := range ps {
			next <- p
		}
		close(next)
		wg.Wait()
	} else {
		for _, p := range ps {
			diff(p, runtime.NumCPU())
		}
	}
	took := time.Since(t0)
	peak := maxRSS()
	var total, read, regions int
	var build time.Duration
	for _, p := range ps {
		if p.err != nil {
			return fmt.Errorf("%s at %d: %w", name, p.off, p.err)
		}
		win := p.win
		regions += len(p.regions)
		var out bytes.Buffer
		t := time.Now()
		if _, err := hdiffpatch.Patch(bytes.NewReader(win), int64(len(win)), bytes.NewReader(p.patch), int64(len(p.patch)), int64(p.end-p.off), &out); err != nil {
			return fmt.Errorf("%s at %d: patch: %w", name, p.off, err)
		}
		build += time.Since(t)
		if !bytes.Equal(out.Bytes(), target[p.off:p.end]) {
			return fmt.Errorf("%s at %d: the chunk does not rebuild", name, p.off)
		}
		total += len(p.patch)
		read += len(win)
	}
	n := max(len(ps), 1)
	extra := ""
	if margin == cdc {
		extra = fmt.Sprintf(", %d more held as is, %d stored alone", same, alone)
	}
	if margin == anchored2 {
		extra = fmt.Sprintf(", anchors %d base (a %.2f MB table) + %d target in %.2fs, %d matched, %.1f regions a chunk, %d fell back",
			nb, mb(int64(nb*16)), nt, index.Seconds(), len(ms), float64(regions)/float64(n), fellBack)
	} else if margin == matched || margin == anchored {
		extra = fmt.Sprintf(", matching %.2fs, %.1f regions a chunk, %d fell back", index.Seconds(), float64(regions)/float64(n), fellBack)
	}
	fmt.Printf("  %-30s %8.2f MB  diff %6.2fs  peak %6.0f MB (+%5.0f MB over the inputs)  chunk build %6.1f ms, reads %6.1f MB of base  [%d chunks%s]\n",
		name, mb(int64(total)), took.Seconds(), mb(peak), mb(peak-loaded), float64(build.Microseconds())/1000/float64(n), mb(int64(read/n)), n, extra)
	return nil
}

// maxRSS is the process's peak resident set so far, in bytes.
func maxRSS() int64 {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	if runtime.GOOS == "darwin" {
		return ru.Maxrss
	}
	return ru.Maxrss << 10
}

func mb(n int64) float64 { return float64(n) / 1e6 }

// matched, as a margin, diffs each chunk against the base regions matches finds for it;
// anchored, against a window of ±1 chunk where most of its matches say it sits in the base,
// and the regions of matches elsewhere.
const (
	matched   = -2
	anchored  = -3
	cdc       = -4 // base and target cut at content-defined boundaries, chunk the average
	anchored2 = -5 // anchored, its matches from content-defined anchors as a store would index them
)

// anchorMatches indexes base's anchors and looks up target's: a match where a key recurs.
func anchorMatches(base, target []byte) ([]match, int, int) {
	bo, bk := anchors.Points(base)
	idx := make(map[uint64]int, len(bk))
	for i, k := range bk {
		if _, ok := idx[k]; !ok {
			idx[k] = bo[i]
		}
	}
	to, tk := anchors.Points(target)
	var ms []match
	for i, k := range tk {
		if b, ok := idx[k]; ok {
			ms = append(ms, match{to[i], b})
		}
	}
	return ms, len(bk), len(tk)
}

const (
	block    = 1 << 10  // bytes a match covers
	joinGap  = 64 << 10 // matches closer than this in the base are one region
	pad      = 32 << 10 // a region reaches this far past its first and last match
	maxShare = 3        // a chunk's regions total at most this many times its length
)

type match struct{ t, b int } // a block at base offset b recurs at target offset t

// matches finds blocks of base, at multiples of block, recurring anywhere in target, by a
// rolling hash over every target offset: after a match the next is looked for a block on.
func matches(base, target []byte) []match {
	idx := make(map[uint64]int32, len(base)/block)
	for b := 0; b+block <= len(base); b += block {
		h := buzhash(base[b : b+block])
		if _, ok := idx[h]; !ok {
			idx[h] = int32(b)
		}
	}
	var ms []match
	if len(target) < block {
		return ms
	}
	h := buzhash(target[:block])
	next := 0
	for t := 0; ; t++ {
		if t >= next {
			if b, ok := idx[h]; ok && bytes.Equal(base[b:int(b)+block], target[t:t+block]) {
				ms = append(ms, match{t, int(b)})
				next = t + block
			}
		}
		if t+block >= len(target) {
			return ms
		}
		h = bits.RotateLeft64(h, 1) ^ bits.RotateLeft64(table[target[t]], block%64) ^ table[target[t+block]]
	}
}

// regionsOf joins the base offsets matched in [off, end) into regions, padded, keeping the
// best matched up to maxShare times the chunk, in base order; nil if nothing matched.
func regionsOf(ms []match, off, end, baseLen int) [][2]int {
	lo := sort.Search(len(ms), func(i int) bool { return ms[i].t >= off })
	var bs []int
	for _, m := range ms[lo:] {
		if m.t >= end {
			break
		}
		bs = append(bs, m.b)
	}
	if len(bs) == 0 {
		return nil
	}
	slices.Sort(bs)
	type region struct{ lo, hi, n int }
	var rs []region
	for _, b := range bs {
		if k := len(rs) - 1; k >= 0 && b-rs[k].hi <= joinGap {
			rs[k].hi, rs[k].n = b+block, rs[k].n+1
			continue
		}
		rs = append(rs, region{b, b + block, 1})
	}
	slices.SortFunc(rs, func(a, b region) int { return b.n - a.n })
	var out [][2]int
	total := 0
	for _, r := range rs {
		lo, hi := max(0, r.lo-pad), min(baseLen, r.hi+pad)
		if total > 0 && total+hi-lo > maxShare*(end-off) {
			break
		}
		out = append(out, [2]int{lo, hi})
		total += hi - lo
	}
	slices.SortFunc(out, func(a, b [2]int) int { return a[0] - b[0] })
	merged := out[:1]
	for _, r := range out[1:] { // padding can make neighbours overlap
		if k := len(merged) - 1; r[0] <= merged[k][1] {
			merged[k][1] = max(merged[k][1], r[1])
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

var table = func() (t [256]uint64) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range t {
		t[i] = r.Uint64()
	}
	return
}()

func buzhash(b []byte) uint64 {
	var h uint64
	for i, c := range b {
		h ^= bits.RotateLeft64(table[c], len(b)-1-i)
	}
	return h
}

// move writes in with a 4 MiB block from a fifth of the way in moved to four fifths, and a
// byte changed every 256 KiB: content that moved far, as between releases of a database.
func move(in, out string) error {
	b, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	const n = 4 << 20
	from, to := len(b)/5, len(b)*4/5
	if to+n > len(b) || from+n > to {
		return fmt.Errorf("%s: %d bytes, too small to move 4 MiB far", in, len(b))
	}
	blk := slices.Clone(b[from : from+n])
	rest := slices.Concat(b[:from], b[from+n:])
	t := slices.Concat(rest[:to-n], blk, rest[to-n:])
	for i := 128 << 10; i < len(t); i += 256 << 10 {
		t[i] ^= 0x5a
	}
	return os.WriteFile(out, t, 0o644)
}

// anchoredRegions groups the chunk's matches by shift (base offset less target offset): the
// largest group places a window of ±chunk around the chunk's span shifted so; the others,
// padded, are added while the whole stays under (maxShare+1) chunks. nil if nothing matched.
func anchoredRegions(ms []match, off, end, chunk, baseLen int) [][2]int {
	lo := sort.Search(len(ms), func(i int) bool { return ms[i].t >= off })
	var in []match
	for _, m := range ms[lo:] {
		if m.t >= end {
			break
		}
		in = append(in, m)
	}
	if len(in) == 0 {
		return nil
	}
	slices.SortFunc(in, func(a, b match) int { return (a.b - a.t) - (b.b - b.t) })
	type group struct{ shift, n, bLo, bHi int }
	var gs []group
	for _, m := range in {
		d := m.b - m.t
		if k := len(gs) - 1; k >= 0 && d-gs[k].shift <= joinGap {
			gs[k].n++
			gs[k].bLo, gs[k].bHi = min(gs[k].bLo, m.b), max(gs[k].bHi, m.b+block)
			continue
		}
		gs = append(gs, group{d, 1, m.b, m.b + block})
	}
	slices.SortFunc(gs, func(a, b group) int { return b.n - a.n })
	top := gs[0]
	out := [][2]int{{max(0, off+top.shift-chunk), min(baseLen, end+top.shift+chunk)}}
	total := out[0][1] - out[0][0]
	for _, g := range gs[1:] {
		r := [2]int{max(0, g.bLo-pad), min(baseLen, g.bHi+pad)}
		if total+r[1]-r[0] > (maxShare+1)*(end-off) {
			break
		}
		out = append(out, r)
		total += r[1] - r[0]
	}
	slices.SortFunc(out, func(a, b [2]int) int { return a[0] - b[0] })
	merged := out[:1]
	for _, r := range out[1:] {
		if k := len(merged) - 1; r[0] <= merged[k][1] {
			merged[k][1] = max(merged[k][1], r[1])
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

// cuts returns the ends of b's content-defined chunks of about avg bytes (FastCDC: a gear
// hash, a stricter mask before avg than after, chunks between avg/4 and avg*4).
func cuts(b []byte, avg int) []int {
	lb := bits.Len(uint(avg)) - 1
	maskS, maskL := ^uint64(0)<<(64-(lb+2)), ^uint64(0)<<(64-(lb-2))
	var out []int
	for at := 0; at < len(b); {
		n := min(len(b)-at, avg*4)
		end := n
		if n > avg/4 {
			var h uint64
			i := avg / 4
			for ; i < min(avg, n); i++ {
				h = h<<1 + gear[b[at+i]]
				if h&maskS == 0 {
					end = i + 1
					goto cut
				}
			}
			for ; i < n; i++ {
				h = h<<1 + gear[b[at+i]]
				if h&maskL == 0 {
					end = i + 1
					goto cut
				}
			}
		}
	cut:
		at += end
		out = append(out, at)
	}
	return out
}

func bstart(cuts []int, i int) int {
	if i == 0 {
		return 0
	}
	return cuts[i-1]
}

var gear = func() (t [256]uint64) {
	r := rand.New(rand.NewPCG(3, 4))
	for i := range t {
		t[i] = r.Uint64()
	}
	return
}()

// keyStats compares ways of picking anchor points, each keyed by the minhash of the
// anchors.Key bytes after it (the least hash of their 16-byte windows), and the exact key on
// today's points: how many target anchors the base holds.
func keyStats(basePath, targetPath string) error {
	base, err := os.ReadFile(basePath)
	if err != nil {
		return err
	}
	target, err := os.ReadFile(targetPath)
	if err != nil {
		return err
	}
	fmt.Printf("== %s -> %s\n", basePath, targetPath)
	minKey := func(b []byte, off int) uint64 {
		span := b[off : off+anchors.Key]
		least := ^uint64(0)
		for j := 0; j+16 <= len(span); j++ {
			least = min(least, xxhash.Sum64(span[j:j+16]))
		}
		return least
	}
	type picker struct {
		name   string
		points func(b []byte) []int
		exact  bool
	}
	gearShift := func(shift uint) func(b []byte) []int {
		return func(b []byte) []int {
			var out []int
			var h uint64
			next := 64
			for i := 0; i+anchors.Key <= len(b); i++ {
				h = h<<shift + gear[b[i]]
				if i >= next && h>>(64-gearBits) == 0 {
					out = append(out, i)
					next = i + anchors.Key
				}
			}
			return out
		}
	}
	ps := []picker{
		{"gear 64 B, exact key", gearShift(1), true},
		{"gear 64 B", gearShift(1), false},
		{"gear 32 B", gearShift(2), false},
		{"gear 16 B", gearShift(4), false},
		{"winnow 16 B, 16 KiB", winnow(16, 16<<10), false},
		{"winnow 16 B, 24 KiB", winnow(16, 24<<10), false},
	}
	{
		t0 := time.Now()
		s, n := anchors.Shared(anchors.Keys(base), anchors.Keys(target))
		fmt.Printf("  %-22s %5d of %5d held (%5.1f%%), %.2fs\n", "internal/anchors", s, n, 100*float64(s)/float64(max(n, 1)), time.Since(t0).Seconds())
	}
	for _, p := range ps {
		t0 := time.Now()
		key := func(b []byte, off int) uint64 {
			if p.exact {
				return xxhash.Sum64(b[off : off+anchors.Key])
			}
			return minKey(b, off)
		}
		held := map[uint64]bool{}
		for _, o := range p.points(base) {
			held[key(base, o)] = true
		}
		to := p.points(target)
		n := 0
		for _, o := range to {
			if held[key(target, o)] {
				n++
			}
		}
		fmt.Printf("  %-22s %5d of %5d held (%5.1f%%), one per %5.1f KB, %.2fs\n", p.name, n, len(to), 100*float64(n)/float64(max(len(to), 1)), float64(len(target))/float64(max(len(to), 1))/1e3, time.Since(t0).Seconds())
	}
	return nil
}

// winnow picks, in each window of w positions, the one whose k-byte span hashes least (the
// leftmost of ties, so a run of one byte is one point), once per new minimum, anchors.Key
// apart at least: a change moves a point only if it touches the
// least span or makes a lesser one, and content shared over w+k bytes keeps a point.
func winnow(k, w int) func(b []byte) []int {
	return func(b []byte) []int {
		n := len(b) - anchors.Key + 1
		if n <= 0 {
			return nil
		}
		hs := make([]uint64, n)
		for i := range hs {
			hs[i] = xxhash.Sum64(b[i : i+k])
		}
		var out []int
		var dq []int // positions, their hashes increasing
		last := -1
		for i := range hs {
			for len(dq) > 0 && hs[dq[len(dq)-1]] > hs[i] {
				dq = dq[:len(dq)-1]
			}
			dq = append(dq, i)
			if dq[0] <= i-w {
				dq = dq[1:]
			}
			if i >= w-1 && dq[0] != last && (len(out) == 0 || dq[0] >= out[len(out)-1]+anchors.Key) {
				last = dq[0]
				out = append(out, last)
			}
		}
		return out
	}
}

const gearBits = 13 // a gear point about every 2^13 bytes
