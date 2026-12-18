// simhash compares similarity hashes for finding an object's likeliest delta base: their
// speed, and how their scores track how well a delta actually does.
//
//	simhash speed                        throughput on 256 MiB
//	simhash synthetic                    scores against delta ratios on made pairs
//	simhash pair TAR1 MEMBER1 TAR2 MEMBER2   scores for two tar members (delta if small)
package main

import (
	"archive/tar"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"math/bits"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/glaslos/ssdeep"
	"github.com/glaslos/tlsh"

	"github.com/W-Floyd/go-reassemble/spike/zstddelta"
)

// --- MinHash over content-defined chunks ---

var gear [256]uint64

func init() {
	r := rand.New(rand.NewPCG(0x6765, 0x6172))
	for i := range gear {
		gear[i] = r.Uint64()
	}
}

var seed = maphash.MakeSeed()

// chunkHashes splits b at content-defined boundaries (about 8 KiB apart) and hashes each.
func chunkHashes(b []byte) []uint64 {
	const minSize, maxSize, mask = 2 << 10, 64 << 10, 1<<13 - 1
	var out []uint64
	for len(b) > 0 {
		n := len(b)
		if n > minSize {
			var h uint64
			end := min(n, maxSize)
			n = end
			for i := minSize; i < end; i++ {
				h = h<<1 + gear[b[i]]
				if h&mask == 0 {
					n = i + 1
					break
				}
			}
		}
		out = append(out, maphash.Bytes(seed, b[:n]))
		b = b[n:]
	}
	return out
}

// windowHashes samples b's 64-byte windows: the gear hash depends only on the last 64 bytes
// read, and about one window in 256 is kept. An edit changes only the samples within 64
// bytes of it, so scattered edits that spoil every chunk leave most samples alone.
func windowHashes(b []byte) []uint64 {
	var out []uint64
	var h uint64
	for i, c := range b {
		h = h<<1 + gear[c]
		if i >= 64 && h&255 == 0 {
			out = append(out, h)
		}
	}
	return out
}

const k = 128 // MinHash slots: 32 bands of 4 for an exact-match index

var mixers = func() (m [k]uint64) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range m {
		m[i] = r.Uint64() | 1
	}
	return
}()

type minhash [k]uint64

func minHash(b []byte) minhash { return minOf(chunkHashes(b)) }

func windowMinHash(b []byte) minhash { return minOf(windowHashes(b)) }

func minOf(features []uint64) minhash {
	var m minhash
	for i := range m {
		m[i] = ^uint64(0)
	}
	for _, h := range features {
		for i := range m {
			v := bits.RotateLeft64(h*mixers[i], 31) * mixers[k-1-i]
			m[i] = min(m[i], v)
		}
	}
	return m
}

func (a minhash) similarity(b minhash) float64 {
	n := 0
	for i := range a {
		if a[i] == b[i] {
			n++
		}
	}
	return float64(n) / k
}

// bandsShared is how many of the 32 band keys (4 slots each) two hashes share: one shared
// band finds a candidate in an exact-match index.
func (a minhash) bandsShared(b minhash) int {
	n := 0
	for i := 0; i < k; i += 4 {
		if a[i] == b[i] && a[i+1] == b[i+1] && a[i+2] == b[i+2] && a[i+3] == b[i+3] {
			n++
		}
	}
	return n
}

// --- scores ---

type scores struct {
	tlshDiff  int     // 0 identical; under ~100 similar
	ssdeep    int     // 0..100 similarity
	minhash   float64 // estimated chunk Jaccard
	bands     int
	window    float64 // estimated Jaccard of sampled 64-byte windows
	wbands    int
	chunkFrac float64 // bytes of b in chunks a holds: what delta screening measures
}

func score(a, b []byte) (s scores, err error) {
	ta, err1 := tlsh.HashBytes(a)
	tb, err2 := tlsh.HashBytes(b)
	if err = errors.Join(err1, err2); err != nil {
		s.tlshDiff = -1
	} else {
		s.tlshDiff = ta.Diff(tb)
	}
	sa, err1 := ssdeep.FuzzyBytes(a)
	sb, err2 := ssdeep.FuzzyBytes(b)
	if errors.Join(err1, err2) == nil {
		s.ssdeep, _ = ssdeep.Distance(sa, sb)
	}
	ma, mb := minHash(a), minHash(b)
	s.minhash, s.bands = ma.similarity(mb), ma.bandsShared(mb)
	wa, wb := windowMinHash(a), windowMinHash(b)
	s.window, s.wbands = wa.similarity(wb), wa.bandsShared(wb)
	s.chunkFrac = float64(sharedBytes(a, b)) / float64(max(len(b), 1))
	return s, nil
}

func sharedBytes(a, b []byte) int {
	in := map[uint64]bool{}
	for _, h := range chunkHashes(a) {
		in[h] = true
	}
	const minSize, maxSize, mask = 2 << 10, 64 << 10, 1<<13 - 1
	shared := 0
	for len(b) > 0 {
		n := len(b)
		if n > minSize {
			var h uint64
			end := min(n, maxSize)
			n = end
			for i := minSize; i < end; i++ {
				h = h<<1 + gear[b[i]]
				if h&mask == 0 {
					n = i + 1
					break
				}
			}
		}
		if in[maphash.Bytes(seed, b[:n])] {
			shared += n
		}
		b = b[n:]
	}
	return shared
}

// deltaRatio is a best-level zstd delta of b against a over b compressed alone.
func deltaRatio(a, b []byte) (float64, error) {
	d, _, err := zstddelta.Encode(a, b)
	if err != nil {
		return 0, err
	}
	alone, _, err := zstddelta.Encode(nil, b)
	if err != nil {
		return 0, err
	}
	return float64(len(d)) / float64(len(alone)), nil
}

// --- modes ---

func noise(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// structured is half noise, half patterned, in 4 KiB blocks, as map data reads.
func structured(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for j := 0; j < n; j += 4096 {
		end := min(j+4096, n)
		if r.IntN(2) == 0 {
			for i := j; i < end; i++ {
				b[i] = byte(r.Uint32())
			}
		} else {
			for i := j; i < end; i++ {
				b[i] = byte(i/64) ^ byte(r.IntN(4))
			}
		}
	}
	return b
}

func speed() {
	r := rand.New(rand.NewPCG(3, 4))
	data := structured(r, 256<<20)
	fmt.Printf("%s/%s, %d CPUs, %s; 256 MiB, one stream\n", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.Version())
	run := func(name string, f func()) {
		t0 := time.Now()
		f()
		el := time.Since(t0).Seconds()
		fmt.Printf("  %-26s %7.0f MB/s\n", name, float64(len(data))/el/1e6)
	}
	run("tlsh", func() { tlsh.HashBytes(data) })
	run("ssdeep", func() { ssdeep.FuzzyBytes(data) })
	run("minhash (chunks + 128 mins)", func() { minHash(data) })
	run("chunking alone", func() { chunkHashes(data) })
	run("minhash (64-byte windows)", func() { windowMinHash(data) })
}

func synthetic() {
	r := rand.New(rand.NewPCG(5, 6))
	const n = 16 << 20
	base := structured(r, n)
	scattered := slices.Clone(base)
	for i := 0; i < n; i += 6 << 10 {
		scattered[i] ^= 0xff
	}
	sparse := slices.Clone(base)
	for i := 0; i < n; i += 256 << 10 {
		copy(sparse[i:], noise(r, 64))
	}
	pairs := []struct {
		name string
		b    []byte
	}{
		{"identical", base},
		{"sparse edits (64 B every 256 KiB)", sparse},
		{"scattered (1 B every 6 KiB)", scattered},
		{"insertion near the start", slices.Concat(base[:1000], []byte("inserted"), base[1000:n-8])},
		{"half shared", slices.Concat(base[:n/2], structured(r, n/2))},
		{"a third shared", slices.Concat(base[:n/3], structured(r, n-n/3))},
		{"blocks shuffled (1 MiB)", shuffled(r, base, 1<<20)},
		{"unrelated, same kind", structured(r, n)},
		{"unrelated noise", noise(r, n)},
	}
	fmt.Printf("%-36s %9s %7s %8s %6s %8s %6s %10s %12s\n", "16 MiB pair", "tlsh diff", "ssdeep", "chunk mh", "bands", "window mh", "bands", "chunk frac", "delta/alone")
	for _, p := range pairs {
		s, _ := score(base, p.b)
		dr, err := deltaRatio(base, p.b)
		ds := fmt.Sprintf("%.3f", dr)
		if err != nil {
			ds = "-"
		}
		fmt.Printf("%-36s %9d %7d %8.3f %6d %8.3f %6d %10.3f %12s\n", p.name, s.tlshDiff, s.ssdeep, s.minhash, s.bands, s.window, s.wbands, s.chunkFrac, ds)
	}
}

func shuffled(r *rand.Rand, b []byte, block int) []byte {
	idx := r.Perm(len(b) / block)
	out := make([]byte, 0, len(b))
	for _, i := range idx {
		out = append(out, b[i*block:(i+1)*block]...)
	}
	return out
}

func member(path, name string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err != nil {
			return nil, fmt.Errorf("%s in %s: %w", name, path, err)
		}
		if h.Name == name {
			return io.ReadAll(tr)
		}
	}
}

func pair(args []string) error {
	a, err := member(args[0], args[1])
	if err != nil {
		return err
	}
	b, err := member(args[2], args[3])
	if err != nil {
		return err
	}
	timed := func(name string, f func()) {
		t0 := time.Now()
		f()
		fmt.Printf("  %-8s %6.1f s for %d + %d bytes\n", name, time.Since(t0).Seconds(), len(a), len(b))
	}
	var t1, t2 *tlsh.TLSH
	timed("tlsh", func() { t1, _ = tlsh.HashBytes(a); t2, _ = tlsh.HashBytes(b) })
	var s1, s2 string
	timed("ssdeep", func() { s1, _ = ssdeep.FuzzyBytes(a); s2, _ = ssdeep.FuzzyBytes(b) })
	var m1, m2, w1, w2 minhash
	timed("minhash", func() { m1, m2 = minHash(a), minHash(b) })
	timed("window", func() { w1, w2 = windowMinHash(a), windowMinHash(b) })
	sd, _ := ssdeep.Distance(s1, s2)
	td := -1
	if t1 != nil && t2 != nil {
		td = t1.Diff(t2)
	}
	fmt.Printf("  tlsh diff %d, ssdeep %d, chunk minhash %.3f (bands %d), window minhash %.3f (bands %d), chunk frac %.3f\n", td, sd, m1.similarity(m2), m1.bandsShared(m2), w1.similarity(w2), w1.bandsShared(w2), float64(sharedBytes(a, b))/float64(len(b)))
	if len(a)+len(b) <= 300<<20 {
		dr, err := deltaRatio(a, b)
		if err != nil {
			return err
		}
		fmt.Printf("  delta/alone %.3f\n", dr)
	}
	return nil
}

func main() {
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "speed":
		speed()
	case len(os.Args) == 2 && os.Args[1] == "synthetic":
		synthetic()
	case len(os.Args) == 6 && os.Args[1] == "pair":
		err = pair(os.Args[2:])
	default:
		err = errors.New("usage: simhash speed | synthetic | pair TAR1 MEMBER1 TAR2 MEMBER2")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
