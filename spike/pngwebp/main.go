// Spike: PNG pixels unfiltered, and as lossless WebP (cwebp and dwebp on PATH); see README.md.
// Usage: pngwebp SAMPLEDIR PAIRSFILE PAIRDIR, PAIRSFILE lines "path|old id|new id", PAIRDIR holding id.png.
package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
)

var enc, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBestCompression))

func zs(b []byte) int { return len(enc.EncodeAll(b, nil)) }

type ihdr struct {
	w, h              int
	depth, color, ilc byte
	plte, trns        []byte
}

func (h ihdr) channels() int { return map[byte]int{0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[h.color] }

// parsed is a PNG's IHDR, its IDATs' zlib stream, and its other bytes.
func parse(b []byte) (h ihdr, z, rest []byte, ok bool) {
	if len(b) < 8 || string(b[1:4]) != "PNG" {
		return h, nil, nil, false
	}
	rest = append(rest, b[:8]...)
	for p := 8; p+12 <= len(b); {
		n := int(binary.BigEndian.Uint32(b[p:]))
		if p+12+n > len(b) {
			return h, nil, nil, false
		}
		typ, d := string(b[p+4:p+8]), b[p+8:p+8+n]
		if typ == "IHDR" && n >= 13 {
			h.w, h.h, h.depth, h.color, h.ilc = int(binary.BigEndian.Uint32(d)), int(binary.BigEndian.Uint32(d[4:])), d[8], d[9], d[12]
		}
		if typ == "PLTE" {
			h.plte = d
		}
		if typ == "tRNS" {
			h.trns = d
		}
		if typ == "IDAT" {
			z = append(z, d...)
			rest = append(rest, b[p:p+8]...)
			rest = append(rest, b[p+8+n:p+12+n]...)
		} else {
			rest = append(rest, b[p:p+12+n]...)
		}
		p += 12 + n
	}
	return h, z, rest, h.w > 0 && len(z) > 6
}

// passes are the images the plain text holds rows of: Adam7's seven, or the whole.
func passes(h ihdr) [][2]int {
	if h.ilc == 0 {
		return [][2]int{{h.w, h.h}}
	}
	var out [][2]int
	for _, a := range [][4]int{{0, 0, 8, 8}, {4, 0, 8, 8}, {0, 4, 4, 8}, {2, 0, 4, 4}, {0, 2, 2, 4}, {1, 0, 2, 2}, {0, 1, 1, 2}} {
		w, hh := (h.w-a[0]+a[2]-1)/a[2], (h.h-a[1]+a[3]-1)/a[3]
		if w > 0 && hh > 0 {
			out = append(out, [2]int{w, hh})
		}
	}
	return out
}

func paeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	pa, pb, pc := abs(p-int(a)), abs(p-int(b)), abs(p-int(c))
	if pa <= pb && pa <= pc {
		return a
	}
	if pb <= pc {
		return b
	}
	return c
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// filterRows applies (undo false) or removes (undo true) each row's filter; in holds rows
// with their filter bytes, raw rows without.
func filterRows(h ihdr, in []byte, undo bool) (out, filters []byte, ok bool) {
	bpp := max(1, h.channels()*int(h.depth)/8)
	var raw []byte
	pos := 0
	for _, pd := range passes(h) {
		rb := (pd[0]*h.channels()*int(h.depth) + 7) / 8
		prev := make([]byte, rb)
		for range pd[1] {
			if pos+1+rb > len(in) {
				return nil, nil, false
			}
			f, row := in[pos], in[pos+1:pos+1+rb]
			pos += 1 + rb
			cur := make([]byte, rb)
			for i := range rb {
				var a, c byte
				if i >= bpp {
					a, c = cur[i-bpp], prev[i-bpp]
				}
				b := prev[i]
				var pred byte
				switch f {
				case 0:
				case 1:
					pred = a
				case 2:
					pred = b
				case 3:
					pred = byte((int(a) + int(b)) / 2)
				case 4:
					pred = paeth(a, b, c)
				default:
					return nil, nil, false
				}
				cur[i] = row[i] + pred
			}
			filters = append(filters, f)
			raw = append(raw, cur...)
			prev = cur
		}
	}
	return raw, filters, pos == len(in)
}

// refilter is filterRows' inverse: the rows filtered with filters.
func refilter(h ihdr, raw, filters []byte) []byte {
	bpp := max(1, h.channels()*int(h.depth)/8)
	var out []byte
	pos, k := 0, 0
	for _, pd := range passes(h) {
		rb := (pd[0]*h.channels()*int(h.depth) + 7) / 8
		prev := make([]byte, rb)
		for range pd[1] {
			cur := raw[pos : pos+rb]
			pos += rb
			f := filters[k]
			k++
			out = append(out, f)
			for i := range rb {
				var a, c byte
				if i >= bpp {
					a, c = cur[i-bpp], prev[i-bpp]
				}
				b := prev[i]
				var pred byte
				switch f {
				case 1:
					pred = a
				case 2:
					pred = b
				case 3:
					pred = byte((int(a) + int(b)) / 2)
				case 4:
					pred = paeth(a, b, c)
				}
				out = append(out, cur[i]-pred)
			}
			prev = cur
		}
	}
	return out
}

type res struct {
	ok, exact                 bool // parsed and unfiltered; re-filtering gives the plain text back
	png, zPng, zRest, zCorr   int
	zFiltered, zRaw, zFilters int
	webp                      int // lossless WebP bytes; 0 if not tried or not exact
	webpWhy                   string
	webpTime                  time.Duration
	raw, filters, plain       []byte
}

func measure(path string, b []byte, webp bool) res {
	h, z, rest, ok := parse(b)
	if !ok {
		return res{}
	}
	zr, err := zlib.NewReader(bytes.NewReader(z))
	if err != nil {
		return res{}
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		return res{}
	}
	_, corr, _, err := preflate.Analyze(z[2:len(z)-4], 0)
	if err != nil {
		return res{}
	}
	raw, filters, ok := filterRows(h, plain, true)
	if !ok {
		return res{}
	}
	r := res{ok: true, png: len(b), zPng: zs(b), zRest: zs(rest), zCorr: zs(corr), zFiltered: zs(plain), zRaw: zs(raw), zFilters: zs(filters),
		raw: raw, filters: filters, plain: plain}
	r.exact = bytes.Equal(refilter(h, raw, filters), plain)
	if webp {
		r.webp, r.webpWhy, r.webpTime = webpSize(path, raw, h)
	}
	return r
}

// rgba is what a decoder that keeps colour under transparency gives for raw's pixels, and
// whether those pixels can be mapped back to raw (a palette with no repeated entry).
func rgba(h ihdr, raw []byte) (pix []byte, why string) {
	if h.ilc != 0 {
		return nil, "interlaced"
	}
	if h.color != 3 && h.depth != 8 {
		return nil, fmt.Sprintf("depth %d", h.depth)
	}
	rb := (h.w*h.channels()*int(h.depth) + 7) / 8
	pal := map[[4]byte]bool{}
	var entries [][4]byte
	if h.color == 3 {
		for i := 0; i+3 <= len(h.plte); i += 3 {
			e := [4]byte{h.plte[i], h.plte[i+1], h.plte[i+2], 255}
			if i/3 < len(h.trns) {
				e[3] = h.trns[i/3]
			}
			if pal[e] {
				return nil, "palette repeats"
			}
			pal[e] = true
			entries = append(entries, e)
		}
	}
	for y := range h.h {
		row := raw[y*rb : (y+1)*rb]
		for x := range h.w {
			var px [4]byte
			switch h.color {
			case 0:
				px = [4]byte{row[x], row[x], row[x], 255}
				if len(h.trns) == 2 && h.trns[1] == row[x] {
					px[3] = 0
				}
			case 2:
				px = [4]byte{row[3*x], row[3*x+1], row[3*x+2], 255}
				if len(h.trns) == 6 && h.trns[1] == px[0] && h.trns[3] == px[1] && h.trns[5] == px[2] {
					px[3] = 0
				}
			case 3:
				per := 8 / int(h.depth)
				i := int(row[x/per]>>(8-int(h.depth)*(x%per+1))) & (1<<h.depth - 1)
				if i >= len(entries) {
					return nil, "index past palette"
				}
				px = entries[i]
			case 4:
				px = [4]byte{row[2*x], row[2*x], row[2*x], row[2*x+1]}
			case 6:
				copy(px[:], row[4*x:])
			}
			pix = append(pix, px[:]...)
		}
	}
	return pix, ""
}

// webpSize encodes the PNG as lossless WebP, keeping colour under transparency, and checks
// the pixels decode back to the PNG's own.
func webpSize(path string, raw []byte, h ihdr) (int, string, time.Duration) {
	want, why := rgba(h, raw)
	if want == nil {
		return 0, why, 0
	}
	dir, _ := os.MkdirTemp("", "webp")
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "o.webp")
	t := time.Now()
	if err := exec.Command("cwebp", "-quiet", "-lossless", "-exact", "-z", "9", path, "-o", out).Run(); err != nil {
		return 0, "cwebp failed", 0
	}
	took := time.Since(t)
	pam := filepath.Join(dir, "o.pam")
	if err := exec.Command("dwebp", "-quiet", out, "-pam", "-o", pam).Run(); err != nil {
		return 0, "dwebp failed", took
	}
	got, _ := os.ReadFile(pam)
	if !bytes.HasSuffix(got, want) {
		return 0, "pixels differ", took
	}
	fi, _ := os.Stat(out)
	return int(fi.Size()), "", took
}

func mb(n int) float64 { return float64(n) / 1e6 }

func diff(a, b []byte) int {
	p, err := hdiffpatch.Diff(a, b, 1)
	if err != nil {
		return -1
	}
	return zs(p)
}

func main() {
	files, _ := filepath.Glob(filepath.Join(os.Args[1], "*.png"))
	outs := make([]chan res, len(files))
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	for i, f := range files {
		outs[i] = make(chan res, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			b, _ := os.ReadFile(f)
			r := measure(f, b, true)
			r.raw, r.filters, r.plain = nil, nil, nil
			outs[i] <- r
		}()
	}
	var n, bad, inexact, webpN int
	var asIs, filtered, unfiltered, webpS, webpBase, best int
	why := map[string]int{}
	var webpT time.Duration
	start := time.Now()
	for i, f := range files {
		r := <-outs[i]
		if !r.ok {
			bad++
			continue
		}
		n++
		if !r.exact {
			inexact++
		}
		asIs += r.zPng
		filtered += r.zRest + r.zCorr + r.zFiltered
		unfiltered += r.zRest + r.zCorr + r.zRaw + r.zFilters
		w := r.zPng
		if r.webp > 0 {
			webpN++
			w = r.webp + r.zRest + r.zCorr + r.zFilters
			webpBase += r.zPng
			webpS += w
			webpT += r.webpTime
		} else {
			why[r.webpWhy]++
		}
		best += min(r.zPng, w, r.zRest+r.zCorr+r.zFiltered)
		log.Printf("%d/%d %s %d B: zstd png %d, filtered %d, raw %d + filters %d, webp %d %s %s", i+1, len(files), filepath.Base(f)[:12], r.png,
			r.zPng, r.zFiltered, r.zRaw, r.zFilters, r.webp, r.webpWhy, r.webpTime.Round(time.Millisecond))
		if (i+1)%100 == 0 {
			log.Printf("== %d/%d in %s: as is %.2f MB, filtered %.2f, unfiltered %.2f, webp where exact %.2f (those as is %.2f), best %.2f", i+1, len(files),
				time.Since(start).Round(time.Second), mb(asIs), mb(filtered), mb(unfiltered), mb(webpS), mb(webpBase), mb(best))
		}
	}
	fmt.Printf("%d PNGs (%d not parsed); %d did not re-filter exactly\n", n, bad, inexact)
	fmt.Printf("stored (zstd, plus head and corrections): as is %.2f MB; filtered rows %.2f; raw pixels + filter bytes %.2f\n", mb(asIs), mb(filtered), mb(unfiltered))
	fmt.Printf("webp lossless -z 9, exact on %d: %.2f MB vs %.2f MB as is (%s cwebp); not webp: %v\n", webpN, mb(webpS), mb(webpBase), webpT.Round(time.Second), why)
	fmt.Printf("best of as is, filtered, webp per file: %.2f MB\n", mb(best))
	pairs(os.Args[2], os.Args[3])
}

func pairs(list, dir string) {
	f, _ := os.Open(list)
	sc := bufio.NewScanner(f)
	var n, sameRaw, filteredD, rawD, newAlone int
	for sc.Scan() {
		x := strings.Split(sc.Text(), "|")
		pa, pb := filepath.Join(dir, x[1]+".png"), filepath.Join(dir, x[2]+".png")
		a, _ := os.ReadFile(pa)
		b, _ := os.ReadFile(pb)
		ra, rb := measure(pa, a, false), measure(pb, b, false)
		if !ra.ok || !rb.ok {
			continue
		}
		n++
		if bytes.Equal(ra.raw, rb.raw) {
			sameRaw++
		}
		filteredD += diff(ra.plain, rb.plain) + rb.zCorr + rb.zRest
		rawD += diff(ra.raw, rb.raw) + rb.zFilters + rb.zCorr + rb.zRest
		newAlone += rb.zPng
		log.Printf("pair %d %s: alone %d, filtered delta %d, raw delta %d", n, x[0], rb.zPng, diff(ra.plain, rb.plain), diff(ra.raw, rb.raw))
	}
	fmt.Printf("pairs: %d, %d with the same pixels; new alone %.2f MB, delta of filtered rows %.2f MB, delta of raw pixels %.2f MB (each + head, corrections, filters)\n",
		n, sameRaw, mb(newAlone), mb(filteredD), mb(rawD))
}
