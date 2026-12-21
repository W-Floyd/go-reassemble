// baserecall measures how well two searches across a store find a target's base: pack's
// minhash band search (objects sharing a band key with the target, by how many) and an
// anchor index (objects holding the target's anchor keys, by how many, ignoring keys more
// than a few objects hold). The index is every file of at least 64 KiB under OLD; the
// targets are NEW's files at the same paths, and synthetic variants of OLD's files: dense
// edits, half new, assembled from three files, a block moved.
//
//	go run ./spike/baserecall OLD NEW
package main

import (
	"fmt"
	"io/fs"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/W-Floyd/go-reassemble/internal/anchors"
	"github.com/W-Floyd/go-reassemble/internal/minhash"
)

// sampleMax is the most anchor keys an object is indexed by (anchors.Sample): SAMPLE_MAX.
var sampleMax = func() int {
	if n, err := strconv.Atoi(os.Getenv("SAMPLE_MAX")); err == nil {
		return n
	}
	return math.MaxInt
}()

const (
	minSize = 64 << 10 // pack's screenMin: smaller objects are not signed
	top     = 4        // pack tries this many candidates found by content (deltaCandidates+1)
	common  = 8        // an anchor key more objects than this hold is ignored, as stop words are
)

type object struct {
	path string
	data []byte
	sig  minhash.Sigs
	keys []uint64
}

// query is a target and the objects whose content it holds: any of them in the top counts.
type query struct {
	kind  string
	data  []byte
	bases []int
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: baserecall OLD NEW")
		os.Exit(2)
	}
	objs, err := load(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	byPath := map[string]int{}
	for i, o := range objs {
		byPath[o.path] = i
	}
	var total int64
	for _, o := range objs {
		total += int64(len(o.data))
	}
	fmt.Printf("index: %d objects, %.0f MB\n", len(objs), float64(total)/1e6)

	t0 := time.Now()
	bands := map[uint64][]int{}
	keyHolders := map[uint64][]int{}
	scale := map[int]int{} // each object's sampling scale (anchors.Sample)
	for i := range objs {
		o := &objs[i]
		o.sig = minhash.Sum(o.data)
		for _, b := range o.sig.BandKeys() {
			bands[b] = append(bands[b], i)
		}
		_, o.keys = anchors.Points(o.data)
		kept, sc := anchors.Sample(o.keys, sampleMax)
		scale[i] = sc
		for _, k := range kept {
			keyHolders[k] = append(keyHolders[k], i)
		}
	}
	nKeys, stop := 0, 0
	for _, hs := range keyHolders {
		nKeys++
		if len(hs) > common {
			stop++
		}
	}
	fmt.Printf("indexed in %.1fs: %d band keys, %d anchor keys (%d held by more than %d objects, ignored)\n\n",
		time.Since(t0).Seconds(), len(bands), nKeys, stop, common)

	var qs []query
	err = filepath.WalkDir(os.Args[2], func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return err
		}
		rel, _ := filepath.Rel(os.Args[2], p)
		i, ok := byPath[rel]
		if !ok {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil || len(b) < minSize {
			return err
		}
		if !slices.Equal(b, objs[i].data) { // unchanged files are found by hash, not searched
			qs = append(qs, query{"next release", b, []int{i}})
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	r := rand.New(rand.NewPCG(1, 2))
	for n := 0; n < 90; n++ {
		i := r.IntN(len(objs))
		o := objs[i].data
		switch n % 6 {
		case 0, 4, 5: // a byte changed every 200, 50 or 30, as rows of a database rewritten
			every := map[int]int{0: 200, 4: 50, 5: 30}[n%6]
			b := slices.Clone(o)
			for j := r.IntN(every); j < len(b); j += every {
				b[j] ^= byte(1 + r.IntN(255))
			}
			qs = append(qs, query{fmt.Sprintf("edits every %d", every), b, []int{i}})
		case 1: // its first half, then new bytes
			b := slices.Clone(o[:len(o)/2])
			b = append(b, noise(r, len(o)-len(b))...)
			qs = append(qs, query{"half new", b, []int{i}})
		case 2: // a third of each of three files
			j, k := r.IntN(len(objs)), r.IntN(len(objs))
			b := slices.Concat(o[:len(o)/3], objs[j].data[len(objs[j].data)/3:2*len(objs[j].data)/3], objs[k].data[2*len(objs[k].data)/3:])
			qs = append(qs, query{"assembled from 3", b, []int{i, j, k}})
		case 3: // a fifth moved from the start to the end
			f := len(o) / 5
			qs = append(qs, query{"block moved", slices.Concat(o[f:], o[:f]), []int{i}})
		}
	}

	type tally struct{ n, mh1, mhTop, an1, anTop, mhAll, anAll int }
	sizeOf := func(n int) string {
		if n < 1<<20 {
			return "<1 MiB"
		}
		return ">=1 MiB"
	}
	tallies := map[string]*tally{}
	var kinds []string
	var mhTime, anTime time.Duration
	for _, q := range qs {
		kind := q.kind + ", " + sizeOf(len(q.data))
		t, ok := tallies[kind]
		if !ok {
			t = &tally{}
			tallies[kind] = t
			kinds = append(kinds, kind)
		}
		t.n++
		t0 := time.Now()
		s := minhash.Sum(q.data)
		votes := map[int]int{}
		for _, b := range s.BandKeys() {
			for _, i := range bands[b] {
				votes[i]++
			}
		}
		mh := rank(votes)
		mhTime += time.Since(t0)
		t0 = time.Now()
		_, keys := anchors.Points(q.data)
		votes = map[int]int{}
		for _, k := range uniq(keys) {
			if hs := keyHolders[k]; len(hs) <= common {
				for _, i := range hs {
					votes[i] += scale[i]
				}
			}
		}
		an := rank(votes)
		anTime += time.Since(t0)
		count := func(ranked []int, first, all *int, top1 *int) {
			if len(ranked) > 0 && slices.Contains(q.bases, ranked[0]) {
				*top1++
			}
			hits := 0
			for _, i := range ranked[:min(top, len(ranked))] {
				if slices.Contains(q.bases, i) {
					hits++
				}
			}
			if hits > 0 {
				*first++
			}
			if hits == len(uniqInts(q.bases)) {
				*all++
			}
		}
		count(mh, &t.mhTop, &t.mhAll, &t.mh1)
		count(an, &t.anTop, &t.anAll, &t.an1)
	}
	slices.Sort(kinds)
	fmt.Printf("%-28s %7s   %-31s   %-31s\n", "", "", "minhash bands", "anchor index")
	fmt.Printf("%-28s %7s   %9s %9s %11s   %9s %9s %11s\n", "target", "count", "top 1", "top 4", "all in 4", "top 1", "top 4", "all in 4")
	pct := func(a, n int) string { return fmt.Sprintf("%3d (%3.0f%%)", a, 100*float64(a)/float64(max(n, 1))) }
	for _, k := range kinds {
		t := tallies[k]
		fmt.Printf("%-28s %7d   %9s %9s %11s   %9s %9s %11s\n", k, t.n, pct(t.mh1, t.n), pct(t.mhTop, t.n), pct(t.mhAll, t.n), pct(t.an1, t.n), pct(t.anTop, t.n), pct(t.anAll, t.n))
	}
	fmt.Printf("\nsearch time over %d targets: minhash %.2fs, anchors %.2fs (both hashing the target)\n", len(qs), mhTime.Seconds(), anTime.Seconds())
}

func load(root string) ([]object, error) {
	var objs []object
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return err
		}
		info, err := d.Info()
		if err != nil || info.Size() < minSize {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		objs = append(objs, object{path: rel, data: b})
		return nil
	})
	return objs, err
}

// rank is the objects voted for, most votes first, ties by index.
func rank(votes map[int]int) []int {
	out := make([]int, 0, len(votes))
	for i := range votes {
		out = append(out, i)
	}
	sort.Slice(out, func(a, b int) bool {
		if votes[out[a]] != votes[out[b]] {
			return votes[out[a]] > votes[out[b]]
		}
		return out[a] < out[b]
	})
	return out
}

func uniq(ks []uint64) []uint64 {
	s := slices.Clone(ks)
	slices.Sort(s)
	return slices.Compact(s)
}

func uniqInts(xs []int) []int {
	s := slices.Clone(xs)
	slices.Sort(s)
	return slices.Compact(s)
}

func noise(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}
