// Command recompress-spike reports, for each compressed stream in each file, how small a
// delta from the best single pinned encoder's re-encoding is.
//
//	recompress-spike [-v] FILE...
package main

import (
	"flag"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/W-Floyd/go-reassemble/spike/recompress"
)

func main() {
	verbose := flag.Bool("v", false, "print every stream, not just per-file totals")
	flag.Parse()
	encs := recompress.Encoders()
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "streams\tcompressed\tstore whole\tbest delta\tdelta %\texact\tbest encoder\tfile\t")
	var tc, tb, td, ts, te int
	for _, path := range flag.Args() {
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			continue
		}
		rs, err := recompress.Analyze(data, encs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			continue
		}
		var c, b, d, e int
		counts := map[string]int{}
		for _, r := range rs {
			best := r.Measures[0]
			c, b, d = c+len(r.Compressed), b+r.Baseline, d+len(best.Delta)
			if best.Exact {
				e++
			}
			counts[best.Encoder]++
			if *verbose {
				fmt.Fprintf(tw, "1\t%d\t%d\t%d\t%.1f\t%v\t%s\t%s: %s\t\n", len(r.Compressed), r.Baseline, len(best.Delta),
					pct(len(best.Delta), len(r.Compressed)), best.Exact, best.Encoder, path, r.Name)
			}
		}
		top, topN := "", 0
		for k, n := range counts {
			if n > topN || n == topN && k < top {
				top, topN = k, n
			}
		}
		fmt.Fprintf(tw, "%d\t%d\t%d\t%d\t%.1f\t%d\t%s\t%s\t\n", len(rs), c, b, d, pct(d, c), e, top, path)
		tc, tb, td, ts, te = tc+c, tb+b, td+d, ts+len(rs), te+e
	}
	fmt.Fprintf(tw, "%d\t%d\t%d\t%d\t%.1f\t%d\t\tTOTAL\t\n", ts, tc, tb, td, pct(td, tc), te)
	tw.Flush()
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}
