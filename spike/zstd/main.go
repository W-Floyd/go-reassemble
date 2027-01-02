// zstd finds which release of libzstd, at which settings, makes the zstd frames in files again to
// the byte. See REPORT.md.
//
//	zstd [-max MB] [-j N] LIBDIR FILE...
//	zstd -classes [-max MB] LIBDIR PLAIN   which releases make the same
//	zstd -probe [-max MB] LIBDIR PLAIN     what, besides release and level, changes the output
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	kzstd "github.com/klauspost/compress/zstd"
)

var magic = []byte{0x28, 0xb5, 0x2f, 0xfd}

type cand struct {
	lib  Lib
	s    Setting
	same int64
}

func (c cand) String() string {
	t := fmt.Sprintf("%s -%d", c.lib.Version, c.s.Level)
	if c.s.WindowLog != 0 {
		t += fmt.Sprintf(" wlog=%d", c.s.WindowLog)
	}
	if c.s.LDM {
		t += " long"
	}
	if c.s.Workers > 0 {
		t += " mt"
	}
	return t
}

var jobs = flag.Int("j", max(1, runtime.NumCPU()-2), "encoders at once")

// each runs f over n at once, on -j cores.
func each(n int, f func(int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, *jobs)
	for i := range n {
		sem <- struct{}{}
		wg.Go(func() { defer func() { <-sem }(); f(i) })
	}
	wg.Wait()
}

// firstBlock is where the frame's first block ends.
func firstBlock(frame []byte, h kzstd.Header) int64 {
	b := frame[h.HeaderSize:]
	v := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
	n := v >> 3
	if v>>1&3 == 1 {
		n = 1
	}
	return int64(h.HeaderSize + 3 + n)
}

// find screens settings by the frame's first blocks, then runs those left over all of it.
func find(libs []Lib, frame, plain []byte, h kzstd.Header) (exact []cand, best cand, screened int) {
	wlog := 0
	if !h.SingleSegment {
		for wlog = 10; 1<<wlog < h.WindowSize; wlog++ {
		}
	}
	var cs []cand
	for _, l := range libs {
		for level := -7; level <= 22; level++ {
			if level == 0 {
				continue
			}
			for _, workers := range []int{0, 1} {
				for _, long := range []bool{false, true} {
					s := Setting{Level: level, Workers: workers, Checksum: h.HasCheckSum, Pledged: h.HasFCS, LDM: long}
					if long {
						s.WindowLog = wlog
					}
					cs = append(cs, cand{l, s, 0})
				}
			}
		}
	}
	screened = len(cs)
	for _, n := range []int{128 << 10, 1 << 20, len(plain)} {
		n = min(n, len(plain))
		ex := make([]bool, len(cs))
		each(len(cs), func(i int) {
			c := &cs[i]
			c.same, ex[i] = c.lib.Encode(plain, n, frame, c.s)
			// A window the level would not choose itself.
			if c.same < int64(h.HeaderSize) && wlog != 0 && c.s.WindowLog == 0 {
				c.s.WindowLog = wlog
				c.same, ex[i] = c.lib.Encode(plain, n, frame, c.s)
			}
		})
		for i, c := range cs {
			if c.same > best.same {
				best = c
			}
			if ex[i] {
				exact = append(exact, c)
			}
		}
		if n == len(plain) {
			return exact, best, screened
		}
		first := firstBlock(frame, h)
		if cs = slices.DeleteFunc(cs, func(c cand) bool { return c.same < first }); len(cs) == 0 {
			return nil, best, screened
		}
		// Those that go furthest: the rest have differed already.
		top := slices.MaxFunc(cs, func(a, b cand) int { return int(a.same - b.same) }).same
		cs = slices.DeleteFunc(cs, func(c cand) bool { return c.same < top })
	}
	return
}

func klauspost(frame, plain []byte, h kzstd.Header) string {
	for l := kzstd.SpeedFastest; l <= kzstd.SpeedBestCompression; l++ {
		for _, all := range []bool{false, true} {
			opts := []kzstd.EOption{kzstd.WithEncoderLevel(l), kzstd.WithEncoderCRC(h.HasCheckSum), kzstd.WithEncoderConcurrency(1)}
			var b bytes.Buffer
			e, err := kzstd.NewWriter(&b, opts...)
			if err != nil {
				continue
			}
			if all {
				b.Write(e.EncodeAll(plain, nil))
			} else {
				e.Write(plain)
				e.Close()
			}
			if bytes.Equal(b.Bytes(), frame) {
				return fmt.Sprintf("klauspost %v all=%v", l, all)
			}
		}
	}
	return ""
}

func summary(cs []cand) string {
	m := map[string][]string{}
	var keys []string
	for _, c := range cs {
		k := strings.TrimPrefix(c.String(), c.lib.Version+" ")
		if m[k] == nil {
			keys = append(keys, k)
		}
		m[k] = append(m[k], c.lib.Version)
	}
	var out []string
	for _, k := range keys {
		v := m[k]
		out = append(out, fmt.Sprintf("%s {%s}", k, strings.Join(v, " ")))
	}
	return strings.Join(out, "; ")
}

func probe(libs []Lib, plain []byte) {
	type pair struct {
		name string
		a, b Setting
	}
	const k = 128 << 10
	pairs := []pair{
		{"chunks of 10007 or 128K", Setting{Chunk: k}, Setting{Chunk: 10007}},
		{"chunks of 1M or 128K", Setting{Chunk: k}, Setting{Chunk: 1 << 20}},
		{"one shot or streamed", Setting{Chunk: k, Pledged: true}, Setting{OneShot: true}},
		{"mt: 1 or 5 workers", Setting{Chunk: k, Workers: 1}, Setting{Chunk: k, Workers: 5}},
		{"mt: 10007 or 128K", Setting{Chunk: k, Workers: 2}, Setting{Chunk: 10007, Workers: 2}},
		{"mt or one thread", Setting{Chunk: k}, Setting{Chunk: k, Workers: 1}},
	}
	levels := []int{1, 3, 6, 9, 13, 19}
	type res struct{ l, v, p int }
	var rs []res
	for p := range pairs {
		for v := range libs {
			for l := range levels {
				rs = append(rs, res{l, v, p})
			}
		}
	}
	differ := make([]bool, len(rs))
	each(len(rs), func(i int) {
		r := rs[i]
		a, b := pairs[r.p].a, pairs[r.p].b
		a.Level, b.Level = levels[r.l], levels[r.l]
		x, y := libs[r.v].Produce(plain, a), libs[r.v].Produce(plain, b)
		differ[i] = x == nil || !bytes.Equal(x, y)
	})
	for p := range pairs {
		var d []string
		for i, r := range rs {
			if r.p == p && differ[i] {
				d = append(d, fmt.Sprintf("%s/-%d", libs[r.v].Version, levels[r.l]))
			}
		}
		fmt.Printf("%-26s %d of %d differ: %s\n", pairs[p].name, len(d), len(libs)*len(levels), strings.Join(d, " "))
	}
}

func classes(libs []Lib, plain []byte) {
	levels := []int{-3, 1, 3, 6, 9, 12, 15, 17, 19, 22}
	out := make([][]byte, 2*len(levels)*len(libs))
	each(len(out), func(i int) {
		l, rest := libs[i%len(libs)], i/len(libs)
		out[i] = l.Produce(plain, Setting{Level: levels[rest/2], Workers: rest % 2, Chunk: 128 << 10})
	})
	for r := range 2 * len(levels) {
		var groups []string
		for v := range libs {
			if i := r*len(libs) + v; v > 0 && bytes.Equal(out[i], out[i-1]) {
				groups[len(groups)-1] += " " + libs[v].Version
			} else {
				groups = append(groups, libs[v].Version)
			}
		}
		fmt.Printf("-%-3d workers=%d  %s\n", levels[r/2], r%2, strings.Join(groups, " | "))
	}
}

func main() {
	maxMB := flag.Int("max", 64, "skip frames holding more MB")
	probing := flag.Bool("probe", false, "vary how libzstd is called")
	classing := flag.Bool("classes", false, "compare releases")
	flag.Parse()
	libs, err := Load(flag.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *probing || *classing {
		plain, err := os.ReadFile(flag.Arg(1))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		f := probe
		if *classing {
			f = classes
		}
		f(libs, plain[:min(len(plain), *maxMB<<20)])
		return
	}
	dec, _ := kzstd.NewReader(nil, kzstd.WithDecoderMaxWindow(2<<30-1), kzstd.WithDecoderMaxMemory(uint64(*maxMB)<<20))
	total, found := 0, 0
	for _, f := range flag.Args()[1:] {
		data, err := os.ReadFile(f)
		if err != nil {
			fmt.Println(err)
			continue
		}
		for at := 0; ; {
			i := bytes.Index(data[at:], magic)
			if i < 0 {
				break
			}
			at += i
			n := libs[0].FrameSize(data[at:])
			var h kzstd.Header
			if n == 0 || h.Decode(data[at:]) != nil {
				at += 4
				continue
			}
			frame := data[at : at+n]
			at += n
			plain, err := dec.DecodeAll(frame, nil)
			name := fmt.Sprintf("%s@%d", filepath.Base(f), at-n)
			if err != nil || len(plain) == 0 {
				fmt.Printf("%-50s %d bytes: skipped: %v\n", name, n, err)
				continue
			}
			t := time.Now()
			ex, best, tried := find(libs, frame, plain, h)
			d := time.Since(t).Seconds()
			total++
			head := fmt.Sprintf("%-50s %9d of %9d  win=%d fcs=%v crc=%v", name, n, len(plain), h.WindowSize, h.HasFCS, h.HasCheckSum)
			switch k := ""; {
			case len(ex) > 0:
				found++
				fmt.Printf("%s  EXACT %s  [%d tried, %.1fs]\n", head, summary(ex), tried, d)
			default:
				if k = klauspost(frame, plain, h); k != "" {
					found++
					fmt.Printf("%s  EXACT %s\n", head, k)
				} else {
					fmt.Printf("%s  NOT; best %v to byte %d  [%.1fs]\n", head, best, best.same, d)
				}
			}
		}
	}
	fmt.Printf("%d of %d frames\n", found, total)
}
