// imageflate surveys a store's images and measures what turning PNGs into raw pixels would
// gain: how much they are, how their image data compresses as pixels, whether preflate
// reproduces their zlib streams, and how changed images delta as PNG against as pixels.
//
//	imageflate STORE [MAX]   survey up to MAX images (all by default)
package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
	"github.com/W-Floyd/go-reassemble/ops/zstdpatch"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

func kind(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		return "png"
	case len(b) >= 12 && bytes.HasPrefix(b, []byte("RIFF")) && string(b[8:12]) == "WEBP":
		if len(b) >= 16 && string(b[12:16]) == "VP8L" {
			return "webp-lossless"
		}
		return "webp"
	case bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}):
		return "jpeg"
	case bytes.HasPrefix(b, []byte("GIF8")):
		return "gif"
	}
	return ""
}

// png is a PNG split into its image data and the rest.
type png struct {
	width, height        int
	depth, color, interl byte
	idat                 []byte // the zlib stream, IDAT chunks joined
	filtered             []byte // inflated: each row a filter byte, then its bytes
}

func parsePNG(b []byte) (*png, error) {
	p := &png{}
	b = b[8:]
	for len(b) >= 12 {
		n := int(binary.BigEndian.Uint32(b))
		if n < 0 || 12+n > len(b) {
			return nil, errors.New("truncated chunk")
		}
		typ, data := string(b[4:8]), b[8:8+n]
		if crc32.ChecksumIEEE(b[4:8+n]) != binary.BigEndian.Uint32(b[8+n:]) {
			return nil, fmt.Errorf("%s: bad crc", typ)
		}
		switch typ {
		case "IHDR":
			p.width, p.height = int(binary.BigEndian.Uint32(data)), int(binary.BigEndian.Uint32(data[4:]))
			p.depth, p.color, p.interl = data[8], data[9], data[12]
		case "IDAT":
			p.idat = append(p.idat, data...)
		}
		b = b[12+n:]
	}
	r, err := zlib.NewReader(bytes.NewReader(p.idat))
	if err != nil {
		return nil, err
	}
	if p.filtered, err = io.ReadAll(r); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *png) bpp() int { // bytes a pixel, rounded up, for the filters
	ch := map[byte]int{0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[p.color]
	return max(1, ch*int(p.depth)/8)
}

// unfilter reverses each row's filter; the filter bytes, kept, make it invertible.
func (p *png) unfilter() ([]byte, []byte, error) {
	if p.interl != 0 {
		return nil, nil, errors.New("interlaced")
	}
	ch := map[byte]int{0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[p.color]
	stride := (p.width*ch*int(p.depth) + 7) / 8
	if len(p.filtered) != p.height*(stride+1) {
		return nil, nil, fmt.Errorf("%d bytes, want %d", len(p.filtered), p.height*(stride+1))
	}
	bpp := p.bpp()
	px := make([]byte, p.height*stride)
	filters := make([]byte, p.height)
	for y := 0; y < p.height; y++ {
		f, src := p.filtered[y*(stride+1)], p.filtered[y*(stride+1)+1:(y+1)*(stride+1)]
		filters[y] = f
		cur := px[y*stride : (y+1)*stride]
		var prev []byte
		if y > 0 {
			prev = px[(y-1)*stride : y*stride]
		}
		for x := range src {
			var a, b, c byte
			if x >= bpp {
				a = cur[x-bpp]
			}
			if prev != nil {
				b = prev[x]
				if x >= bpp {
					c = prev[x-bpp]
				}
			}
			switch f {
			case 0:
				cur[x] = src[x]
			case 1:
				cur[x] = src[x] + a
			case 2:
				cur[x] = src[x] + b
			case 3:
				cur[x] = src[x] + byte((int(a)+int(b))/2)
			case 4:
				cur[x] = src[x] + paeth(a, b, c)
			default:
				return nil, nil, fmt.Errorf("filter %d", f)
			}
		}
	}
	return px, filters, nil
}

func paeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	pa, pb, pc := abs(p-int(a)), abs(p-int(b)), abs(p-int(c))
	switch {
	case pa <= pb && pa <= pc:
		return a
	case pb <= pc:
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

var enc, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))

func zsize(b []byte) int { return len(enc.EncodeAll(b, nil)) }

type tally struct{ n, bytes int }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: imageflate STORE [MAX]")
		os.Exit(2)
	}
	limit := -1
	if len(os.Args) > 2 {
		limit, _ = strconv.Atoi(os.Args[2])
	}
	st, err := fsstore.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer st.Close()
	a := reassemble.New(st, builtin.Registry())
	ctx := context.Background()

	// Images by the paths recipes name their inputs at.
	paths := map[reassemble.Hash]string{}
	err = st.AllRecipes(func(r *reassemble.Recipe) error {
		if r.Meta == nil {
			return nil
		}
		for _, e := range r.Meta.Entries {
			if e.Input >= len(r.Inputs) || r.Inputs[e.Input].Ref == nil {
				continue
			}
			switch strings.ToLower(path.Ext(e.Path)) {
			case ".png", ".webp", ".jpg", ".jpeg", ".gif":
				paths[r.Inputs[e.Input].Ref.SHA256] = e.Path
			}
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%d distinct images named in recipes\n", len(paths))

	kinds := map[string]*tally{}
	var pngs, pngFail, preflateOK, preflateFail int
	var idatBytes, filteredBytes, zFiltered, zPixels, corrBytes int
	var preflateTime time.Duration
	byKey := map[string][]reassemble.Hash{} // for changed pairs: same path, other content
	bodies := map[reassemble.Hash][]byte{}
	done := 0
	for h, p := range paths {
		if limit >= 0 && done >= limit {
			break
		}
		done++
		var buf bytes.Buffer
		if err := a.Build(ctx, h, &buf); err != nil {
			continue
		}
		b := buf.Bytes()
		k := kind(b)
		if k == "" {
			k = "other"
		}
		if kinds[k] == nil {
			kinds[k] = &tally{}
		}
		kinds[k].n++
		kinds[k].bytes += len(b)
		if k != "png" {
			continue
		}
		pngs++
		pp, err := parsePNG(b)
		if err != nil {
			pngFail++
			continue
		}
		px, _, err := pp.unfilter()
		if err != nil {
			pngFail++
			continue
		}
		idatBytes += len(pp.idat)
		filteredBytes += len(pp.filtered)
		zFiltered += zsize(pp.filtered)
		zPixels += zsize(px)
		// preflate takes the raw deflate stream: the zlib header off, the Adler-32 kept as
		// residue by a real analyzer.
		t0 := time.Now()
		if len(pp.idat) > 6 {
			_, corr, _, err := preflate.Analyze(pp.idat[2:len(pp.idat)-4], preflate.ChunkPlain)
			if err == nil {
				preflateOK++
				corrBytes += len(corr)
			} else {
				preflateFail++
			}
		}
		preflateTime += time.Since(t0)
		key := reassemble.PathKey(p)
		byKey[key] = append(byKey[key], h)
		bodies[h] = b
	}

	fmt.Printf("\n%-14s %8s %14s\n", "kind", "count", "bytes")
	var names []string
	for k := range kinds {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		fmt.Printf("%-14s %8d %14d\n", k, kinds[k].n, kinds[k].bytes)
	}
	fmt.Printf("\nPNG: %d, %d not parsed or interlaced\n", pngs, pngFail)
	fmt.Printf("  image data, zlib as stored:        %12d bytes\n", idatBytes)
	fmt.Printf("  inflated, filtered rows:           %12d bytes\n", filteredBytes)
	fmt.Printf("  filtered rows, zstd default:       %12d bytes (%.0f%% of stored)\n", zFiltered, 100*float64(zFiltered)/float64(max(idatBytes, 1)))
	fmt.Printf("  pixels (unfiltered), zstd default: %12d bytes (%.0f%% of stored)\n", zPixels, 100*float64(zPixels)/float64(max(idatBytes, 1)))
	fmt.Printf("  preflate: %d reproduced (%d bytes of corrections), %d not, %.1f s\n", preflateOK, corrBytes, preflateFail, preflateTime.Seconds())

	// Changed images: two contents at one path key, of similar size.
	var pairs, deltaPNG, deltaPx, alonePNG, alonePx, deltaF, aloneF int
	for _, hs := range byKey {
		if len(hs) != 2 {
			continue
		}
		x, y := bodies[hs[0]], bodies[hs[1]]
		if len(x) > 2*len(y) || len(y) > 2*len(x) {
			continue
		}
		px, py := pixels(x), pixels(y)
		fx, fy := filtered(x), filtered(y)
		if px == nil || py == nil || fx == nil || fy == nil {
			continue
		}
		d3, _, e3 := zstdpatch.Encode(fx, fy)
		a3, _, _ := zstdpatch.Encode(nil, fy)
		if e3 != nil {
			continue
		}
		deltaF += len(d3)
		aloneF += len(a3)
		d1, _, e1 := zstdpatch.Encode(x, y)
		d2, _, e2 := zstdpatch.Encode(px, py)
		a1, _, _ := zstdpatch.Encode(nil, y)
		a2, _, _ := zstdpatch.Encode(nil, py)
		if e1 != nil || e2 != nil {
			continue
		}
		pairs++
		deltaPNG += len(d1)
		deltaPx += len(d2)
		alonePNG += len(a1)
		alonePx += len(a2)
	}
	fmt.Printf("\nChanged PNGs (same path, two contents): %d pairs\n", pairs)
	fmt.Printf("  as PNG:    delta %10d bytes, alone %10d (delta %.0f%% of alone)\n", deltaPNG, alonePNG, 100*float64(deltaPNG)/float64(max(alonePNG, 1)))
	fmt.Printf("  as filtered rows: delta %10d bytes, alone %10d (delta %.0f%% of alone)\n", deltaF, aloneF, 100*float64(deltaF)/float64(max(aloneF, 1)))
	fmt.Printf("  as pixels: delta %10d bytes, alone %10d (delta %.0f%% of alone)\n", deltaPx, alonePx, 100*float64(deltaPx)/float64(max(alonePx, 1)))
}

func pixels(b []byte) []byte {
	p, err := parsePNG(b)
	if err != nil {
		return nil
	}
	px, _, err := p.unfilter()
	if err != nil {
		return nil
	}
	return px
}

func filtered(b []byte) []byte {
	p, err := parsePNG(b)
	if err != nil {
		return nil
	}
	return p.filtered
}
