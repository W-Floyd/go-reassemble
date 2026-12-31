// Command reparse is a spike: deflate streams rebuilt from a shorter search than their encoder's,
// and what that got wrong. See REPORT.md.
//
//	go run ./spike/reparse FILE...   # each compressed by zlib levels 6 and 9, and rebuilt
package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/W-Floyd/go-rankflate"

	"github.com/W-Floyd/go-reassemble/internal/zlib"
)

func main() {
	for _, p := range os.Args[1:] {
		if err := file(p); err != nil {
			fmt.Fprintln(os.Stderr, p, err)
			os.Exit(1)
		}
	}
}

// fastest is the least of three runs, in MB/s of n bytes.
func fastest(n int, f func() error) (float64, error) {
	best := time.Hour
	for range 3 {
		t := time.Now()
		if err := f(); err != nil {
			return 0, err
		}
		best = min(best, time.Since(t))
	}
	return float64(n) / 1e6 / best.Seconds(), nil
}

func file(path string) error {
	ctx := context.Background()
	plain, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, level := range []int{6, 9} {
		p := zlib.Params{Level: level, WindowBits: -15, MemLevel: 8}
		var want []byte
		speed, err := fastest(len(plain), func() (err error) {
			want, err = zlib.Deflate(nil, plain, p)
			return
		})
		if err != nil {
			return err
		}
		fmt.Printf("%-6s zlib level %d: %d to %d, %.0f MB/s of plain text\n", filepath.Base(path), level, len(plain), len(want), speed)
		for _, k := range []int{0, 32, 8, 4, 2, 1} {
			ps := rankflate.ZlibParams(level, k)
			var side bytes.Buffer
			x, err := rankflate.AnalyzeStream(ctx, bytes.NewReader(want), int64(len(want)), nopWriter{}, &side, &rankflate.Options{Params: &ps, Adapt: -1})
			if err != nil {
				return err
			}
			var speeds [2]float64
			for i, workers := range []int{1, 8} {
				if speeds[i], err = fastest(len(plain), func() error {
					var got bytes.Buffer
					got.Grow(len(want))
					if err := rankflate.RebuildStream(ctx, &x.Index, bytes.NewReader(plain), bytes.NewReader(side.Bytes()), &got, &rankflate.Options{Workers: workers}); err != nil {
						return err
					}
					if !bytes.Equal(got.Bytes(), want) {
						return fmt.Errorf("rebuilt other bytes")
					}
					return nil
				}); err != nil {
					return err
				}
			}
			fmt.Printf("    search of %4d: side %7d = %5.2f%%, rebuilt at %4.0f MB/s, on 8 cores %4.0f\n", k, side.Len(), 100*float64(side.Len())/float64(len(want)), speeds[0], speeds[1])
		}
	}
	return nil
}

type nopWriter struct{}

func (nopWriter) Write(b []byte) (int, error) { return len(b), nil }
