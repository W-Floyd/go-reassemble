// Command zipvfs-spike measures how a ZIPVFS file would decompose.
//
//	zipvfs-spike stat FILE...          layout, byte accounting, zlib headers
//	zipvfs-spike dedup OLD NEW         pages and images NEW shares with OLD
//	zipvfs-spike preflate [-n N] FILE  corrections per page; rebuilds the file from
//	                                   residue + plain pages + corrections (all pages if N=0)
//	zipvfs-spike inflate FILE OUT      writes the decompressed database
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"hash/adler32"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/W-Floyd/go-reassemble/ops/preflate"
	"github.com/W-Floyd/go-reassemble/spike/zipvfs"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "stat":
		for _, p := range args {
			if err = stat(p); err != nil {
				break
			}
		}
	case "dedup":
		if len(args) != 2 {
			usage()
		}
		err = dedup(args[0], args[1])
	case "preflate":
		fs := flag.NewFlagSet("preflate", flag.ExitOnError)
		n := fs.Int("n", 2000, "pages to sample; 0 for all, and rebuild the whole file")
		fs.Parse(args)
		if fs.NArg() != 1 {
			usage()
		}
		err = pf(fs.Arg(0), *n)
	case "inflate":
		if len(args) != 2 {
			usage()
		}
		err = inflate(args[0], args[1])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: zipvfs-spike stat FILE... | dedup OLD NEW | preflate [-n N] FILE | inflate FILE OUT")
	os.Exit(2)
}

func open(path string) ([]byte, *zipvfs.File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	f, err := zipvfs.Parse(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return data, f, nil
}

func allZero(b []byte) bool { return !slices.ContainsFunc(b, func(c byte) bool { return c != 0 }) }

func stat(path string) error {
	data, f, err := open(path)
	if err != nil {
		return err
	}
	h := f.Header
	fmt.Printf("%s: %d bytes, algo %q, version %d, page %d, %d pages (db %d bytes)\n",
		path, len(data), h.Algo, h.Version, h.PageSize, h.Pages(), h.Size)
	fmt.Printf("  data [%d,%d) gap [%d,%d) freeslot %d nfreeslot %d nfreebyte %d nfreefragment %d\n",
		h.DataStart, h.DataEnd, h.GapStart, h.GapEnd, h.FreeSlot, h.NFreeSlot, h.NFreeByte, h.NFreeFragment)
	rs, err := f.Regions(int64(len(data)))
	if err != nil {
		return fmt.Errorf("%s: accounting: %w", path, err)
	}
	type acc struct {
		n, bytes, nonzero int64
	}
	kinds := map[string]*acc{}
	var order []string
	for _, r := range rs {
		a := kinds[r.Kind]
		if a == nil {
			a = &acc{}
			kinds[r.Kind] = a
			order = append(order, r.Kind)
		}
		a.n++
		a.bytes += r.Len
		if !allZero(data[r.Off : r.Off+r.Len]) {
			a.nonzero++
		}
	}
	fmt.Printf("  regions tile the file exactly:\n")
	for _, k := range order {
		a := kinds[k]
		fmt.Printf("    %-8s %8d runs %12d bytes (%5.2f%%), %d runs not all zero\n", k, a.n, a.bytes,
			100*float64(a.bytes)/float64(len(data)), a.nonzero)
	}
	var unmapped, escaped, used, free, freeBytes int
	for _, e := range f.Entries {
		if e.Off == 0 {
			unmapped++
		}
		if e.Unused == 127 {
			escaped++
		}
	}
	for _, s := range f.Slots {
		if s.Used {
			used++
		} else {
			free++
			freeBytes += s.Payload
		}
	}
	in, n := f.SortedByPage()
	fmt.Printf("  slots: %d used, %d free (%d payload bytes; header says %d/%d); %d unmapped pages; %d entries with unused=127\n",
		used, free, freeBytes, h.NFreeSlot, h.NFreeByte, unmapped, escaped)
	fmt.Printf("  used slots in increasing page order, file order: %d of %d\n", in, n)

	// zlib header byte 2 carries FLEVEL; Inflate checks every image is one whole stream.
	cmf := map[[2]byte]int{}
	var img, bad int64
	sizes := map[int]int{}
	for _, s := range f.UsedSlots() {
		im := s.Image(data)
		img += int64(len(im))
		cmf[[2]byte{im[0], im[1]}]++
		if _, err := f.Inflate(im); err != nil {
			bad++
			if bad < 5 {
				fmt.Printf("  page %d: %v\n", s.Page, err)
			}
		}
		sizes[min(len(im)/512, 8)]++
	}
	fmt.Printf("  images %d bytes (%.2fx of %d); %d failed to inflate exactly; zlib headers %v\n",
		img, float64(used*h.PageSize)/float64(img), used*h.PageSize, bad, cmf)
	fmt.Printf("  image size histogram (512-byte buckets, last is >=4096): %v\n", sizes)
	return nil
}

func hashes(path string) (map[[32]byte]int, map[[32]byte]int, int, error) {
	data, f, err := open(path)
	if err != nil {
		return nil, nil, 0, err
	}
	plain, img := map[[32]byte]int{}, map[[32]byte]int{}
	for _, s := range f.UsedSlots() {
		im := s.Image(data)
		p, err := f.Inflate(im)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("%s: page %d: %w", path, s.Page, err)
		}
		plain[sha256.Sum256(p)] += len(p)
		img[sha256.Sum256(im)] += len(im)
	}
	return plain, img, f.PageSize, nil
}

func dedup(oldPath, newPath string) error {
	op, oi, _, err := hashes(oldPath)
	if err != nil {
		return err
	}
	np, ni, _, err := hashes(newPath)
	if err != nil {
		return err
	}
	report := func(what string, old, cur map[[32]byte]int) {
		var shared, sharedBytes, total, totalBytes int
		for h, b := range cur {
			total++
			totalBytes += b
			if _, ok := old[h]; ok {
				shared++
				sharedBytes += b
			}
		}
		fmt.Printf("  %-6s: %d of %d distinct in new are in old (%.1f%%), %d of %d bytes (%.1f%%)\n",
			what, shared, total, 100*float64(shared)/float64(total), sharedBytes, totalBytes,
			100*float64(sharedBytes)/float64(totalBytes))
	}
	fmt.Printf("%s -> %s\n", oldPath, newPath)
	report("plain", op, np)
	report("images", oi, ni)
	return nil
}

func pf(path string, n int) error {
	data, f, err := open(path)
	if err != nil {
		return err
	}
	slots := f.UsedSlots()
	whole := n == 0
	if !whole && n < len(slots) {
		r := rand.New(rand.NewPCG(1, 2))
		r.Shuffle(len(slots), func(i, j int) { slots[i], slots[j] = slots[j], slots[i] })
		slots = slots[:n]
	}
	type res struct {
		corr   int
		sum    [32]byte // of the corrections
		out    []byte   // the rebuilt image
		err    error
		header bool // zlib header and adler-32 follow from the plain page and a fixed 78 9c
	}
	out := make([]res, len(slots))
	start := time.Now()
	var wg sync.WaitGroup
	next := make(chan int)
	for range runtime.NumCPU() {
		wg.Go(func() {
			for i := range next {
				im := slots[i].Image(data)
				plain, err := f.Inflate(im)
				if err != nil {
					out[i].err = err
					continue
				}
				raw := im[2 : len(im)-4]
				p, corr, m, err := preflate.Analyze(raw, 0)
				if err == nil && (m != len(raw) || !bytes.Equal(p, plain)) {
					err = fmt.Errorf("analyzed %d of %d bytes", m, len(raw))
				}
				if err != nil {
					out[i].err = err
					continue
				}
				re, err := preflate.Recreate(plain, corr)
				if err != nil {
					out[i].err = err
					continue
				}
				img := append([]byte{0x78, 0x9c}, re...)
				img = binary.BigEndian.AppendUint32(img, adler32.Checksum(plain))
				out[i] = res{corr: len(corr), sum: sha256.Sum256(corr), out: img, header: im[0] == 0x78 && im[1] == 0x9c}
			}
		})
	}
	for i := range slots {
		next <- i
	}
	close(next)
	wg.Wait()
	el := time.Since(start)

	var corr, imgBytes, failed, mismatched, odd int
	distinct := map[[32]byte]int{}
	cs := make([]int, 0, len(slots))
	for i, r := range out {
		im := slots[i].Image(data)
		imgBytes += len(im)
		switch {
		case r.err != nil:
			failed++
			if failed < 5 {
				fmt.Printf("  page %d: %v\n", slots[i].Page, r.err)
			}
		case !bytes.Equal(r.out, im):
			mismatched++
		default:
			corr += r.corr
			distinct[r.sum] = r.corr
			cs = append(cs, r.corr)
		}
		if !r.header {
			odd++
		}
	}
	slices.Sort(cs)
	q := func(p float64) int {
		if len(cs) == 0 {
			return 0
		}
		return cs[int(p*float64(len(cs)-1))]
	}
	fmt.Printf("%s: %d pages, %d image bytes, %s on %d cores\n", path, len(slots), imgBytes, el.Round(time.Millisecond), runtime.NumCPU())
	fmt.Printf("  exact %d, failed %d, rebuilt differently %d, header not 78 9c %d\n", len(cs), failed, mismatched, odd)
	fmt.Printf("  corrections %d bytes (%.2f%% of images); per page min %d p50 %d p90 %d p99 %d max %d\n",
		corr, 100*float64(corr)/float64(imgBytes), q(0), q(.5), q(.9), q(.99), q(1))
	var dbytes int
	for _, n := range distinct {
		dbytes += n
	}
	fmt.Printf("  distinct corrections %d, %d bytes: what a store holding each page's separately keeps\n", len(distinct), dbytes)
	if !whole {
		return nil
	}
	// Rebuild the file: the residue (everything but the images) from the original, each
	// image from its plain page and corrections alone.
	rebuilt := slices.Clone(data)
	for _, s := range slots {
		clear(rebuilt[s.Off+6 : s.Off+6+int64(s.Size)])
	}
	for i, s := range slots {
		copy(rebuilt[s.Off+6:], out[i].out)
	}
	fmt.Printf("  whole file from residue + plain pages + corrections: byte-exact %v\n", bytes.Equal(rebuilt, data))
	return nil
}

func inflate(path, outPath string) error {
	data, f, err := open(path)
	if err != nil {
		return err
	}
	db := make([]byte, f.Size)
	for _, s := range f.UsedSlots() {
		p, err := f.Inflate(s.Image(data))
		if err != nil {
			return fmt.Errorf("page %d: %w", s.Page, err)
		}
		copy(db[(s.Page-1)*int64(f.PageSize):], p)
	}
	return os.WriteFile(outPath, db, 0o644)
}
