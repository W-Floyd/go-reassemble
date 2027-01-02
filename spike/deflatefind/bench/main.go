// bench holds whole streams to the encoder the match names, and times that against rankflate and
// preflate. Speeds are of plain text, in MB/s.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	deflate "github.com/W-Floyd/go-deflate"
	"github.com/W-Floyd/go-deflate/inflate"
	"github.com/W-Floyd/go-rankflate"

	"github.com/W-Floyd/go-reassemble/ops/preflate"
)

func main() {
	list, err := os.ReadFile(os.Args[1])
	check(err)
	h, err := os.Open(os.Args[2])
	check(err)
	r := bufio.NewReaderSize(h, 1<<20)
	ctx := context.Background()
	fmt.Println("encoder\tstream\tplain\texact\tencode\trf side\trf %\trf analyze\trf rebuild 1\trf rebuild 8\tpf side\tpf rebuild\tstored side")
	for l := range strings.Lines(string(list)) {
		f := strings.Split(strings.TrimSuffix(l, "\n"), "\t")
		var n [4]byte
		_, err := io.ReadFull(r, n[:])
		check(err)
		s := make([]byte, binary.LittleEndian.Uint32(n[:]))
		_, err = io.ReadFull(r, s)
		check(err)
		name := f[len(f)-1]
		plain, used, err := inflate.Decompress(nil, s, 1<<30)
		if err != nil || used != len(s) {
			fmt.Println(name, "inflate:", used, len(s), err)
			continue
		}
		speed := func(t time.Time) float64 { return float64(len(plain)) / 1e6 / time.Since(t).Seconds() }
		e, err := deflate.ParseEncoder(name)
		check(err)
		t := time.Now()
		out, err := e.Compress(ctx, nil, plain)
		check(err)
		enc := speed(t)
		exact := bytes.Equal(out, s)
		at := 0
		for at < min(len(out), len(s)) && out[at] == s[at] {
			at++
		}
		res := "exact"
		if !exact {
			res = fmt.Sprintf("to %d", at)
		}
		out = nil
		var side bytes.Buffer
		t = time.Now()
		a, err := rankflate.AnalyzeStream(ctx, bytes.NewReader(s), int64(len(s)), io.Discard, &side, &rankflate.Options{Workers: 8})
		check(err)
		an := speed(t)
		var rb [2]float64
		for i, w := range []int{1, 8} {
			var b bytes.Buffer
			b.Grow(len(s))
			t = time.Now()
			check(rankflate.RebuildStream(ctx, &a.Index, bytes.NewReader(plain), bytes.NewReader(side.Bytes()), &b, &rankflate.Options{Workers: w}))
			rb[i] = speed(t)
			if !bytes.Equal(b.Bytes(), s) {
				panic("rankflate")
			}
		}
		pfSide, pf := 0, 0.0
		if len(s) < 30e6 {
			if p, corr, _, err := preflate.Analyze(s, preflate.ChunkPlain); err == nil {
				pfSide = len(corr)
				t = time.Now()
				_, err := preflate.Recreate(p, corr)
				check(err)
				pf = speed(t)
			}
		}
		fmt.Printf("%s\t%d\t%d\t%s\t%.0f\t%d\t%.2f\t%.0f\t%.0f\t%.0f\t%d\t%.0f\t%s\n", name, len(s), len(plain), res, enc, side.Len(), 100*float64(side.Len())/float64(len(s)), an, rb[0], rb[1], pfSide, pf, f[9])
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
