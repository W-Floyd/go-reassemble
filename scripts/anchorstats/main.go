// anchorstats groups pack's pairs by the share of the target's anchors their base holds: how
// well anchors predict a delta, and what dropping pairs below a share would save. What
// reassemble's DefaultAnchorCut was chosen by; measure on a pack run with --tune
// anchor-cut=0, so every pair is diffed and its outcome logged.
//
//	go run ./scripts/anchorstats PACK.log [MIN_ANCHORS]
//
// Targets with fewer than MIN_ANCHORS anchors (default 16, reassemble.DefaultAnchorMin) are
// left out: pack always diffs them.
package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// pair is one pack search's outcome against a base, as its log line gives it.
type pair struct {
	shared, total    int
	outcome          string  // "delta", "no delta", "probed out", or "cut": dropped by the anchors
	ratio            float64 // the delta against the target alone; -1 if none was made
	secs, diff, anch float64
	saved            int64   // bytes a delta saves against the target alone
	path             bool    // the base was at the target's path
	bands, anchors   bool    // content search proposed it: by minhash bands, by the anchor index
	share0           float64 // a cut by signature's share, its counts not logged
}

var (
	deltaLine   = regexp.MustCompile(`: delta of (\d+) bytes against \S+ \([^)]*anchors (\d+)/(\d+); alone (\d+)\) in ([\d.]+)s \(diff ([\d.]+)s, anchors ([\d.]+)s`)
	noDeltaLine = regexp.MustCompile(`: no delta: (\d+) bytes against \S+ \([^)]*anchors (\d+)/(\d+)\), alone (\d+) in ([\d.]+)s \(diff ([\d.]+)s, anchors ([\d.]+)s`)
	probedLine  = regexp.MustCompile(`: no delta: probe against \S+ \([^)]*anchors (\d+)/(\d+)\) kept [\d.]+ of its slices alone in ([\d.]+)s \(diff ([\d.]+)s, anchors ([\d.]+)s`)
	cutLine     = regexp.MustCompile(`: no delta: base \S+ \([^)]*anchors (\d+)/(\d+)\) holds under [\d.]+ of its anchors in ([\d.]+)s \(diff ([\d.]+)s, anchors ([\d.]+)s`)
	// The cut before building the base, from both sides' stored anchors.
	sigCutLine = regexp.MustCompile(`: no delta: base \S+ \(sim [\d.]+, anchors ([\d.]+)\) holds under [\d.]+ of its anchors, by its signature`)
	viaLabel   = regexp.MustCompile(`, (?:also )?by (bands and anchors|bands|anchors)[,;)]`)
)

// parse reads one log line's pair, if it has one.
func parse(line string) (pair, bool) {
	n := func(s string) int { v, _ := strconv.Atoi(s); return v }
	f := func(s string) float64 { v, _ := strconv.ParseFloat(s, 64); return v }
	path := strings.Contains(line, ", at its path")
	var bands, anch bool
	if m := viaLabel.FindStringSubmatch(line); m != nil {
		bands, anch = strings.Contains(m[1], "bands"), strings.Contains(m[1], "anchors")
	}
	if m := deltaLine.FindStringSubmatch(line); m != nil {
		return pair{n(m[2]), n(m[3]), "delta", f(m[1]) / max(f(m[4]), 1), f(m[5]), f(m[6]), f(m[7]), int64(n(m[4]) - n(m[1])), path, bands, anch, 0}, true
	}
	if m := noDeltaLine.FindStringSubmatch(line); m != nil {
		return pair{n(m[2]), n(m[3]), "no delta", f(m[1]) / max(f(m[4]), 1), f(m[5]), f(m[6]), f(m[7]), 0, path, bands, anch, 0}, true
	}
	if m := probedLine.FindStringSubmatch(line); m != nil {
		return pair{n(m[1]), n(m[2]), "probed out", -1, f(m[3]), f(m[4]), f(m[5]), 0, path, bands, anch, 0}, true
	}
	if m := sigCutLine.FindStringSubmatch(line); m != nil {
		return pair{outcome: "cut", ratio: -1, share0: f(m[1]), path: path, bands: bands, anchors: anch}, true
	}
	if m := cutLine.FindStringSubmatch(line); m != nil {
		return pair{n(m[1]), n(m[2]), "cut", -1, f(m[3]), f(m[4]), f(m[5]), 0, path, bands, anch, 0}, true
	}
	return pair{}, false
}

func (p pair) share() float64 { return float64(p.shared) / float64(max(p.total, 1)) }

func main() {
	if len(os.Args) < 2 || len(os.Args) > 3 {
		fmt.Fprintln(os.Stderr, "usage: anchorstats PACK.log [MIN_ANCHORS]")
		os.Exit(2)
	}
	minAnchors := reassemble.DefaultAnchorMin
	if len(os.Args) == 3 {
		v, err := strconv.Atoi(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, "MIN_ANCHORS:", err)
			os.Exit(2)
		}
		minAnchors = v
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	var pairs, small []pair
	cut := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		p, ok := parse(sc.Text())
		switch {
		case !ok:
		case p.outcome == "cut":
			cut++
		case p.total < minAnchors:
			small = append(small, p)
		default:
			pairs = append(pairs, p)
		}
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if len(pairs) == 0 {
		fmt.Fprintln(os.Stderr, "no pairs with anchors in", os.Args[1])
		os.Exit(1)
	}
	report(pairs, small, cut, minAnchors)
	recall(slices.Concat(pairs, small))
}

// recall says, of the deltas found through the target's path, how many each content search
// proposed too: what removing path pairing would lose. And what content search found that
// the path did not. Logs from before pack named the searches have none.
func recall(pairs []pair) {
	type sum struct {
		n     int
		bytes int64
	}
	add := func(s *sum, p pair) { s.n++; s.bytes += p.saved }
	var path, pathBands, pathAnchors, pathEither, bands, anchors, both sum
	for _, p := range pairs {
		if p.outcome != "delta" {
			continue
		}
		if p.path {
			add(&path, p)
			if p.bands {
				add(&pathBands, p)
			}
			if p.anchors {
				add(&pathAnchors, p)
			}
			if p.bands || p.anchors {
				add(&pathEither, p)
			}
			continue
		}
		switch {
		case p.bands && p.anchors:
			add(&both, p)
		case p.bands:
			add(&bands, p)
		case p.anchors:
			add(&anchors, p)
		}
	}
	mb := func(s sum) string { return fmt.Sprintf("%d (%.1f MB)", s.n, float64(s.bytes)/1e6) }
	fmt.Printf("\nDeltas against a base at the target's path: %s; content search proposed the same base by bands %s, by anchors %s, by either %s\n",
		mb(path), mb(pathBands), mb(pathAnchors), mb(pathEither))
	fmt.Printf("Deltas against a base found by content only: by bands alone %s, by anchors alone %s, by both %s\n", mb(bands), mb(anchors), mb(both))
}

func report(pairs, small []pair, cut, minAnchors int) {
	sum := func(ps []pair, v func(pair) float64) (s float64) {
		for _, p := range ps {
			s += v(p)
		}
		return
	}
	count := func(ps []pair, outcome string) (n int) {
		for _, p := range ps {
			if p.outcome == outcome {
				n++
			}
		}
		return
	}
	secs := func(p pair) float64 { return p.secs }
	if cut > 0 {
		fmt.Printf("%d pairs dropped by the anchor cut, outcome unknown: run pack with --tune anchor-cut=0 to measure\n", cut)
	}
	fmt.Printf("%d pairs with under %d target anchors left out (%.1fs, %d deltas)\n", len(small), minAnchors, sum(small, secs), count(small, "delta"))
	fmt.Printf("%d pairs; anchoring took %.1fs in all, diffs %.1fs, pairs %.1fs\n\n", len(pairs),
		sum(pairs, func(p pair) float64 { return p.anch }), sum(pairs, func(p pair) float64 { return p.diff }), sum(pairs, secs))
	edges := []float64{0, 0.01, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9, 1.01}
	fmt.Printf("%15s %6s %6s %9s %11s %19s %10s\n", "anchors shared", "pairs", "delta", "no delta", "probed out", "median delta/alone", "pair time")
	for i := range edges[:len(edges)-1] {
		var band []pair
		for _, p := range pairs {
			if s := p.share(); s >= edges[i] && s < edges[i+1] {
				band = append(band, p)
			}
		}
		if len(band) == 0 {
			continue
		}
		var kept []float64
		for _, p := range band {
			if p.outcome == "delta" {
				kept = append(kept, p.ratio)
			}
		}
		med := "-"
		if len(kept) > 0 {
			slices.Sort(kept)
			med = fmt.Sprintf("%.3f", kept[len(kept)/2])
		}
		fmt.Printf("%6.2f - %-6.2f %6d %6d %9d %11d %19s %9.1fs\n", edges[i], min(edges[i+1], 1), len(band),
			count(band, "delta"), count(band, "no delta"), count(band, "probed out"), med, sum(band, secs))
	}
	fmt.Println("\nDropping pairs below a share, before diffing:")
	for _, c := range edges[1 : len(edges)-1] {
		var below []pair
		for _, p := range pairs {
			if p.share() < c {
				below = append(below, p)
			}
		}
		fmt.Printf("  below %.2f: %d pairs, %.1fs saved, %d deltas lost\n", c, len(below), sum(below, secs), count(below, "delta"))
	}
}
