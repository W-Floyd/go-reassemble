// Command hafformat is a spike: it measures whether the vendor navigation map files (.hafp,
// .haftpt, .hafaip, .hafmma, .hafls, .haftlt, .hafr) have structure an analyzer could
// decompose, and what that would save over today's whole-file delta. See README.md.
//
//	hafformat profile FILE            entropy and zstd ratio per 64 KiB, summarised
//	hafformat scan FILE               compressed-stream signatures; how much inflates
//	hafformat cdc BASE TARGET         content-defined chunks shared, and store estimates
//	hafformat delta BASE TARGET       HDiffPatch delta of BASE against TARGET, as pack makes it
//	hafformat tree FILE               the offset/size table tree of a FORMAT_VERSION file
package main

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"strconv"
	"sync"

	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
	"github.com/W-Floyd/go-reassemble/internal/libzstd"
	"github.com/cespare/xxhash/v2"
	"github.com/klauspost/compress/zstd"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: hafformat profile|scan|tree FILE | cdc|delta BASE TARGET")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "profile":
		err = profile(os.Args[2])
	case "scan":
		err = scan(os.Args[2])
	case "tree":
		err = tree(os.Args[2])
	case "cdc", "delta":
		if len(os.Args) < 4 {
			err = fmt.Errorf("%s needs BASE TARGET", os.Args[1])
			break
		}
		if os.Args[1] == "cdc" {
			err = cdc(os.Args[2], os.Args[3])
		} else {
			err = delta(os.Args[2], os.Args[3])
		}
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func entropy(b []byte) float64 {
	var h [256]int
	for _, c := range b {
		h[c]++
	}
	e := 0.0
	for _, n := range h {
		if n > 0 {
			p := float64(n) / float64(len(b))
			e -= p * math.Log2(p)
		}
	}
	return e
}

// profile prints, per 64 KiB window, the byte entropy and the zstd (fastest) ratio, as a
// histogram and as runs of windows of one class, so tables, raw data and compressed or
// encrypted regions show apart.
func profile(path string) error {
	d, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	const w = 64 << 10
	n := (len(d) + w - 1) / w
	ent := make([]float64, n)
	rat := make([]float64, n)
	var wg sync.WaitGroup
	next := make(chan int)
	for range runtime.NumCPU() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			enc, _ := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
			for i := range next {
				b := d[i*w : min(len(d), (i+1)*w)]
				ent[i] = entropy(b)
				rat[i] = float64(len(enc.EncodeAll(b, nil))) / float64(len(b))
			}
		}()
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
	fmt.Printf("%s: %d bytes, %d windows of 64 KiB\n", path, len(d), n)
	fmt.Println("entropy bits/byte   windows   share")
	var hist [9]int
	for _, e := range ent {
		hist[min(int(e), 7)+boolInt(e >= 7.9)]++
	}
	for i, c := range hist {
		label := fmt.Sprintf("[%d,%d)", i, i+1)
		if i == 7 {
			label = "[7,7.9)"
		} else if i == 8 {
			label = ">=7.9"
		}
		fmt.Printf("  %-10s %12d   %5.1f%%\n", label, c, 100*float64(c)/float64(n))
	}
	fmt.Println("zstd-fastest ratio  windows   share")
	edges := []float64{0.1, 0.3, 0.5, 0.7, 0.9, 0.98, 1.01}
	cnt := make([]int, len(edges))
	for _, r := range rat {
		for j, e := range edges {
			if r < e || j == len(edges)-1 {
				cnt[j]++
				break
			}
		}
	}
	lo := 0.0
	for j, e := range edges {
		fmt.Printf("  [%.2f,%.2f)  %12d   %5.1f%%\n", lo, e, cnt[j], 100*float64(cnt[j])/float64(n))
		lo = e
	}
	// Runs: class of a window by its zstd ratio.
	class := func(r float64) string {
		switch {
		case r < 0.3:
			return "table/sparse"
		case r < 0.9:
			return "data"
		default:
			return "incompressible"
		}
	}
	type run struct {
		c          string
		start, end int
	}
	var runs []run
	for i, r := range rat {
		c := class(r)
		if len(runs) > 0 && runs[len(runs)-1].c == c {
			runs[len(runs)-1].end = i + 1
		} else {
			runs = append(runs, run{c, i, i + 1})
		}
	}
	fmt.Printf("%d runs of one class; longest per class:\n", len(runs))
	for _, c := range []string{"table/sparse", "data", "incompressible"} {
		best, total := run{}, 0
		for _, r := range runs {
			if r.c == c {
				total += r.end - r.start
				if r.end-r.start > best.end-best.start {
					best = r
				}
			}
		}
		fmt.Printf("  %-15s %6d windows total, longest %6d at 0x%x\n", c, total, best.end-best.start, best.start*w)
	}
	if len(runs) <= 40 {
		for _, r := range runs {
			fmt.Printf("  0x%010x-0x%010x %s\n", r.start*w, min(len(d), r.end*w), r.c)
		}
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// scan looks for the magic numbers of common compressed formats and tries to decode at
// each hit: zlib (a CMF/FLG pair with a valid check), gzip, zstd, xz, lz4 frame, bzip2.
// It also tries raw deflate at the start of every record the zlib hits leave unexplained,
// sampled at 4 KiB steps.
func scan(path string) error {
	d, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	type sig struct {
		name  string
		magic []byte
	}
	sigs := []sig{
		{"gzip", []byte{0x1f, 0x8b, 0x08}},
		{"zstd", []byte{0x28, 0xb5, 0x2f, 0xfd}},
		{"xz", []byte{0xfd, '7', 'z', 'X', 'Z', 0}},
		{"lz4f", []byte{0x04, 0x22, 0x4d, 0x18}},
		{"bzip2", []byte("BZh")},
		{"lzma", []byte{0x5d, 0, 0, 0x80, 0}},
		{"PK", []byte("PK\x03\x04")},
	}
	for _, s := range sigs {
		fmt.Printf("%-6s magic hits: %d\n", s.name, bytes.Count(d, s.magic))
	}
	// zlib: every offset with a valid header, inflated.
	hits, ok, okIn, okOut := 0, 0, 0, 0
	for i := 0; i+2 < len(d); i++ {
		if d[i] != 0x78 || (uint(d[i])<<8|uint(d[i+1]))%31 != 0 {
			continue
		}
		hits++
		r, err := zlib.NewReader(bytes.NewReader(d[i:]))
		if err != nil {
			continue
		}
		cr := &countReader{r: bytes.NewReader(d[i:])}
		r, err = zlib.NewReader(cr)
		if err != nil {
			continue
		}
		n, err := io.Copy(io.Discard, io.LimitReader(r, 64<<20))
		if err == nil && n >= 64 {
			ok++
			okIn += cr.n
			okOut += int(n)
			i += cr.n - 1
		}
	}
	fmt.Printf("zlib headers: %d, inflate to >=64 bytes: %d (%d bytes in, %d out)\n", hits, ok, okIn, okOut)
	// raw deflate at 4 KiB steps: a stream that decodes >= 1 KiB without error.
	rawOK := 0
	for i := 0; i < len(d); i += 4096 {
		r := flate.NewReader(bytes.NewReader(d[i:min(len(d), i+1<<20)]))
		n, err := io.Copy(io.Discard, io.LimitReader(r, 1<<20))
		if n >= 1024 && (err == nil || n == 1<<20) {
			rawOK++
		}
	}
	fmt.Printf("raw deflate decoding >=1 KiB at 4 KiB steps: %d of %d offsets\n", rawOK, (len(d)+4095)/4096)
	return nil
}

type countReader struct {
	r *bytes.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func (c *countReader) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}

// gear is FastCDC's table, from a fixed seed so chunks are reproducible.
var gear = func() (g [256]uint64) {
	x := uint64(0x9e3779b97f4a7c15)
	for i := range g {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		g[i] = x
	}
	return
}()

// chunks cuts d by FastCDC with normalised chunking around avg (a power of two).
func chunks(d []byte, avg int) []int {
	bits := 0
	for 1<<bits < avg {
		bits++
	}
	maskS := uint64(1)<<(bits+1) - 1
	maskL := uint64(1)<<(bits-1) - 1
	minSz, maxSz := avg/4, avg*8
	var cuts []int
	for start := 0; start < len(d); {
		end := min(len(d), start+maxSz)
		i := start + minSz
		cut := end
		var h uint64
		for ; i < end; i++ {
			h = h<<1 + gear[d[i]]
			m := maskS
			if i-start >= avg {
				m = maskL
			}
			if h&(m<<(64-bits-1)) == 0 {
				cut = i + 1
				break
			}
		}
		cuts = append(cuts, cut)
		start = cut
	}
	return cuts
}

// cdc chunks both files at several average sizes and reports the share of the target's
// chunks (and bytes) found in the base, then estimates a chunk store: every unique chunk
// of both files compressed on its own with zstd -19, and the same chunks as one zstd -19
// stream (a packed store's best case).
func cdc(basePath, targetPath string) error {
	base, err := os.ReadFile(basePath)
	if err != nil {
		return err
	}
	target, err := os.ReadFile(targetPath)
	if err != nil {
		return err
	}
	avgs := []int{4 << 10, 16 << 10, 64 << 10}
	if v := os.Getenv("HAF_AVG"); v != "" {
		n, _ := strconv.Atoi(v)
		avgs = []int{n}
	}
	estimate := os.Getenv("HAF_ESTIMATE") != ""
	for _, avg := range avgs {
		split := func(d []byte) [][]byte {
			var out [][]byte
			s := 0
			for _, c := range chunks(d, avg) {
				out = append(out, d[s:c])
				s = c
			}
			return out
		}
		bc, tc := split(base), split(target)
		seen := map[uint64]bool{}
		for _, c := range bc {
			seen[xxhash.Sum64(c)] = true
		}
		shared, sharedBytes := 0, 0
		for _, c := range tc {
			if seen[xxhash.Sum64(c)] {
				shared++
				sharedBytes += len(c)
			}
		}
		fmt.Printf("avg %6d: base %d chunks, target %d chunks; target chunks in base %d (%.1f%%), bytes %.1f%%\n",
			avg, len(bc), len(tc), shared, 100*float64(shared)/float64(len(tc)), 100*float64(sharedBytes)/float64(len(target)))
		if !estimate {
			continue
		}
		uniq := map[uint64][]byte{}
		var order []uint64
		for _, c := range append(tc, bc...) {
			h := xxhash.Sum64(c)
			if _, ok := uniq[h]; !ok {
				uniq[h] = c
				order = append(order, h)
			}
		}
		var each int64
		var mu sync.Mutex
		var wg sync.WaitGroup
		next := make(chan []byte, 64)
		for range runtime.NumCPU() {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var sum int64
				for c := range next {
					z, _, err := libzstd.Delta(nil, c, 19, 0)
					if err != nil {
						panic(err)
					}
					sum += int64(min(len(z), len(c)))
				}
				mu.Lock()
				each += sum
				mu.Unlock()
			}()
		}
		var all []byte
		for _, h := range order {
			next <- uniq[h]
			all = append(all, uniq[h]...)
		}
		close(next)
		wg.Wait()
		one, _, err := libzstd.Delta(nil, all, 19, runtime.NumCPU())
		if err != nil {
			return err
		}
		index := int64(len(tc)+len(bc)) * 8 // a 32-byte hash per unique chunk, 8 bytes per reference: lower bound on the reference lists
		index += int64(len(order)) * 32
		fmt.Printf("  unique chunks %d, %d bytes; zstd-19 each %d, as one stream %d; + index ~%d\n",
			len(order), len(all), each, len(one), index)
	}
	return nil
}

// delta reports what pack stores for a release pair today: the newer (TARGET) whole at
// zstd Level, and the older (BASE) as an HDiffPatch delta of the newer.
func delta(basePath, targetPath string) error {
	base, err := os.ReadFile(basePath)
	if err != nil {
		return err
	}
	target, err := os.ReadFile(targetPath)
	if err != nil {
		return err
	}
	tAlone, err := hdiffpatch.AloneSize(bytes.NewReader(target), int64(len(target)), runtime.NumCPU())
	if err != nil {
		return err
	}
	bAlone, err := hdiffpatch.AloneSize(bytes.NewReader(base), int64(len(base)), runtime.NumCPU())
	if err != nil {
		return err
	}
	p, err := hdiffpatch.Diff(target, base, runtime.NumCPU())
	if err != nil {
		return err
	}
	fmt.Printf("target %d alone %d (%.3f); base %d alone %d (%.3f); base as delta of target %d (%.3f of base alone)\n",
		len(target), tAlone, float64(tAlone)/float64(len(target)), len(base), bAlone, float64(bAlone)/float64(len(base)),
		len(p), float64(len(p))/float64(bAlone))
	fmt.Printf("today's store for the pair: %d\n", tAlone+int64(len(p)))
	return nil
}

// tree prints a .haftlt's top table: from 0x80, as many entries as the word at 0x44 of
// (id<<24 | size, offset/2), whose sections tile the bytes after the table; and each
// section's own leading table of (offset, size) pairs, when it has one that tiles it.
func tree(path string) error {
	d, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	u32 := func(o int) int { return int(binary.LittleEndian.Uint32(d[o:])) }
	n := u32(0x44)
	end := 0x80 + 8*n
	first := u32(0x84)
	fmt.Printf("%s: %d bytes, %d sections, table ends 0x%x\n", path, len(d), n, end)
	covered := 0
	for i := range n {
		a, off := u32(0x80+8*i), u32(0x84+8*i)
		start, size := end+2*(off-first), a&0xffffff
		covered += size
		sub := 0
		for pos := 0; start+8*sub+8 <= start+size; sub++ {
			o, l := u32(start+8*sub), u32(start+8*sub+4)
			if (sub == 0 && o < 8) || (sub > 0 && o != pos) || o+l > size {
				break
			}
			pos = o + l
			if pos == size {
				sub++
				break
			}
		}
		fmt.Printf("  id %3d at 0x%08x size %10d sub-entries %d\n", a>>24, start, size, sub)
	}
	fmt.Printf("sections cover %d of %d bytes after the table\n", covered, len(d)-end)
	return nil
}
