// Spike: PNG IDAT streams through preflate and rankflate; see ../pngwebp/README.md.
// Usage: pngflate SAMPLEDIR [PAIRSFILE PAIRDIR], as pngwebp takes them.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	rf "github.com/W-Floyd/go-rankflate"
	"github.com/klauspost/compress/zstd"

	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
)

var enc, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBestCompression))

func zs(b []byte) int { return len(enc.EncodeAll(b, nil)) }

// idat is the PNG's raw deflate stream (IDATs joined, zlib frame off) and its other bytes.
func idat(b []byte) (raw, rest []byte, level byte, ok bool) {
	if len(b) < 8 || string(b[1:4]) != "PNG" {
		return nil, nil, 0, false
	}
	rest = append(rest, b[:8]...)
	var z []byte
	for p := 8; p+12 <= len(b); {
		n := int(binary.BigEndian.Uint32(b[p:]))
		if p+12+n > len(b) {
			return nil, nil, 0, false
		}
		if string(b[p+4:p+8]) == "IDAT" {
			z = append(z, b[p+8:p+8+n]...)
			rest = append(rest, b[p:p+8]...)
			rest = append(rest, b[p+8+n:p+12+n]...)
		} else {
			rest = append(rest, b[p:p+12+n]...)
		}
		p += 12 + n
	}
	if len(z) < 6 || z[1]&0x20 != 0 {
		return nil, nil, 0, false
	}
	return z[2 : len(z)-4], append(rest, z[:2]...), z[1] >> 6, true
}

type res struct {
	png, raw, plain, rest        int
	zPng, zPlain, zRest          int
	pfOK                         bool
	pfCorr, zPfCorr              int
	rfOK                         bool
	rfSide, zRfSide              int
	pfTime, rfTime               time.Duration
	plainBytes, pfCorrB, rfSideB []byte
	level                        byte
}

func measure(b []byte) (res, bool) {
	raw, rest, lvl, ok := idat(b)
	if !ok {
		return res{}, false
	}
	r := res{png: len(b), raw: len(raw), rest: len(rest), zPng: zs(b), zRest: zs(rest), level: lvl}
	t := time.Now()
	plain, corr, _, err := preflate.Analyze(raw, 0)
	r.pfTime = time.Since(t)
	if err == nil {
		r.pfOK, r.pfCorr, r.zPfCorr, r.pfCorrB = true, len(corr), zs(corr), corr
		r.plain, r.zPlain, r.plainBytes = len(plain), zs(plain), plain
	}
	var p, side bytes.Buffer
	t = time.Now()
	_, err = rf.AnalyzeStream(context.Background(), bytes.NewReader(raw), int64(len(raw)), &p, &side, &rf.Options{Workers: 1})
	r.rfTime = time.Since(t)
	if err == nil {
		r.rfOK, r.rfSide, r.zRfSide, r.rfSideB = true, side.Len(), zs(side.Bytes()), side.Bytes()
		if r.plainBytes == nil {
			r.plain, r.zPlain, r.plainBytes = p.Len(), zs(p.Bytes()), p.Bytes()
		}
	}
	return r, true
}

func main() {
	files, _ := filepath.Glob(filepath.Join(os.Args[1], "*.png"))
	var n, notPNG, pfOK, rfOK, pfAccept, rfAccept, either int
	var png, raw, plain, zPng int
	var pfStore, rfStore, bestStore, keepStore int // zstd'd bytes stored per approach
	var pfT, rfT time.Duration
	levels := map[byte]int{}
	var shares []float64
	// Files are measured on every core; results are taken in order, a line each.
	type out struct {
		r  res
		ok bool
	}
	outs := make([]chan out, len(files))
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	for i, f := range files {
		outs[i] = make(chan out, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			b, _ := os.ReadFile(f)
			r, ok := measure(b)
			r.plainBytes, r.pfCorrB, r.rfSideB = nil, nil, nil
			outs[i] <- out{r, ok}
		}()
	}
	start := time.Now()
	for i, f := range files {
		o := <-outs[i]
		r, ok := o.r, o.ok
		log.Printf("%d/%d %s %d B: idat %d plain %d; preflate %v %d B %s; rankflate %v %d B %s", i+1, len(files), filepath.Base(f)[:12], r.png, r.raw, r.plain,
			r.pfOK, r.pfCorr, r.pfTime.Round(time.Millisecond), r.rfOK, r.rfSide, r.rfTime.Round(time.Millisecond))
		if (i+1)%100 == 0 {
			log.Printf("== %d/%d in %s: as is %.2f MB, preflate %.2f MB, rankflate %.2f MB, best %.2f MB stored", i+1, len(files), time.Since(start).Round(time.Second), mb(keepStore), mb(pfStore), mb(rfStore), mb(bestStore))
		}
		if !ok {
			notPNG++
			continue
		}
		n++
		levels[r.level]++
		png += r.png
		raw += r.raw
		zPng += r.zPng
		pfT += r.pfTime
		rfT += r.rfTime
		keepStore += r.zPng
		if r.pfOK {
			pfOK++
			plain += r.plain
			shares = append(shares, float64(r.pfCorr)/float64(max(r.raw, 1)))
		}
		if r.rfOK {
			rfOK++
		}
		// The analyzer's rule: corrections under a quarter of the stream (64 bytes always).
		pfA := r.pfOK && r.pfCorr <= max(64, r.raw/4)
		rfA := r.rfOK && r.rfSide <= max(64, r.raw/4)
		pfS, rfS := r.zPng, r.zPng
		if pfA {
			pfAccept++
			pfS = r.zRest + r.zPlain + r.zPfCorr
		}
		if rfA {
			rfAccept++
			rfS = r.zRest + r.zPlain + r.zRfSide
		}
		if pfA || rfA {
			either++
		}
		pfStore += pfS
		rfStore += rfS
		bestStore += min(pfS, rfS, r.zPng)
	}
	sort.Float64s(shares)
	q := func(p float64) float64 {
		if len(shares) == 0 {
			return 0
		}
		return shares[int(p*float64(len(shares)-1))]
	}
	fmt.Printf("%d PNGs (%d not parsed): %.1f MB, IDAT %.1f MB, plain %.1f MB\n", n, notPNG, mb(png), mb(raw), mb(plain))
	fmt.Printf("zlib FLEVEL: %v\n", levels)
	fmt.Printf("preflate: %d ok, %d under 25%%; corrections/stream p10 %.3f p50 %.3f p90 %.3f; %s\n", pfOK, pfAccept, q(.1), q(.5), q(.9), pfT.Round(time.Millisecond))
	fmt.Printf("rankflate: %d ok, %d under 25%%; %s (1 worker)\n", rfOK, rfAccept, rfT.Round(time.Millisecond))
	fmt.Printf("stored, zstd -19ish: as is %.1f MB; preflate where accepted %.1f MB; rankflate %.1f MB; best of each %.1f MB\n", mb(keepStore), mb(pfStore), mb(rfStore), mb(bestStore))
	if len(os.Args) > 3 {
		pairs(os.Args[2], os.Args[3])
	}
}

func mb(n int) float64 { return float64(n) / 1e6 }

func diff(a, b []byte) int {
	p, err := hdiffpatch.Diff(a, b, 1)
	if err != nil {
		return -1
	}
	return zs(p)
}

// pairs compares deltas between two releases' PNGs of one path: of the files, and of their
// plain text plus the new one's corrections.
func pairs(list, dir string) {
	f, _ := os.Open(list)
	sc := bufio.NewScanner(f)
	var n, same, rawD, plainD, newAlone int
	for sc.Scan() {
		x := strings.Split(sc.Text(), "|")
		a, _ := os.ReadFile(filepath.Join(dir, x[1]+".png"))
		b, _ := os.ReadFile(filepath.Join(dir, x[2]+".png"))
		ra, okA := measure(a)
		rb, okB := measure(b)
		if !okA || !okB || ra.plainBytes == nil || rb.plainBytes == nil {
			continue
		}
		n++
		if bytes.Equal(ra.plainBytes, rb.plainBytes) {
			same++
		}
		rawD += diff(a, b)
		corr := rb.zPfCorr
		if !rb.pfOK || rb.rfOK && rb.zRfSide < corr {
			corr = rb.zRfSide
		}
		plainD += diff(ra.plainBytes, rb.plainBytes) + corr + rb.zRest
		newAlone += rb.zPng
	}
	fmt.Printf("pairs: %d, %d with the same pixels; new alone %.2f MB, delta of files %.2f MB, delta of plain + corrections %.2f MB\n", n, same, mb(newAlone), mb(rawD), mb(plainD))
}
