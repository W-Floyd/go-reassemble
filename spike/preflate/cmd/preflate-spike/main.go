// Command preflate-spike reports, for each deflate stream in each gzip or zip file, how
// large preflate-rs's corrections are, after checking they rebuild the stream byte-exact.
//
//	preflate-spike [-v] FILE...
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/W-Floyd/go-reassemble/ops/preflate"
	"github.com/W-Floyd/go-reassemble/spike/recompress"
)

func main() {
	verbose := flag.Bool("v", false, "print every stream, not just per-file totals")
	flag.Parse()
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "streams\tcompressed\tplain\tcorrections\tcorr % of compressed\tfailed\tanalyze\trebuild\tfile\t")
	var t row
	for _, path := range flag.Args() {
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			continue
		}
		streams, err := recompress.Streams(data)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			continue
		}
		var f row
		for _, s := range streams {
			if s.Format != recompress.Deflate {
				continue
			}
			r := measure(s)
			if r.failed > 0 {
				fmt.Fprintf(os.Stderr, "%s: %s: %v\n", path, s.Name, r.err)
			}
			if *verbose {
				r.print(tw, path+": "+s.Name)
			}
			f.add(r)
		}
		f.print(tw, path)
		t.add(f)
	}
	t.print(tw, "TOTAL")
	tw.Flush()
}

type row struct {
	streams, compressed, plain, corrections, failed int
	analyze, rebuild                                time.Duration
	err                                             error
}

func (a *row) add(b row) {
	a.streams += b.streams
	a.compressed += b.compressed
	a.plain += b.plain
	a.corrections += b.corrections
	a.failed += b.failed
	a.analyze += b.analyze
	a.rebuild += b.rebuild
}

func (r row) print(tw *tabwriter.Writer, name string) {
	pct := 0.0
	if ok := r.compressed; ok > 0 {
		pct = 100 * float64(r.corrections) / float64(ok)
	}
	fmt.Fprintf(tw, "%d\t%d\t%d\t%d\t%.2f\t%d\t%s\t%s\t%s\t\n", r.streams, r.compressed, r.plain, r.corrections, pct,
		r.failed, r.analyze.Round(time.Millisecond), r.rebuild.Round(time.Millisecond), name)
}

// measure analyzes one stream and rebuilds it. A failed stream counts as stored whole: its
// compressed size goes in as corrections, so failures show in the percentage.
func measure(s recompress.Stream) row {
	r := row{streams: 1, compressed: len(s.Compressed)}
	start := time.Now()
	plain, corr, n, err := preflate.Analyze(s.Compressed, 0)
	r.analyze = time.Since(start)
	if err == nil && n != len(s.Compressed) {
		err = fmt.Errorf("consumed %d of %d bytes", n, len(s.Compressed))
	}
	if err == nil && !bytes.Equal(plain, s.Plain) {
		err = fmt.Errorf("plain content differs from Go's inflate")
	}
	if err == nil {
		start = time.Now()
		var got []byte
		got, err = preflate.Recreate(plain, corr)
		r.rebuild = time.Since(start)
		if err == nil && !bytes.Equal(got, s.Compressed) {
			err = fmt.Errorf("rebuild is not byte-exact")
		}
	}
	if err != nil {
		r.failed, r.corrections, r.err = 1, len(s.Compressed), err
		return r
	}
	r.plain, r.corrections = len(plain), len(corr)
	return r
}
