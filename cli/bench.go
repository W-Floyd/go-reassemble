package cli

import (
	"bytes"
	"compress/flate"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	zb "github.com/zeebo/blake3"
	lb "lukechampine.com/blake3"

	izlib "github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
	"github.com/spf13/cobra"
)

// A bench measures a tunable on this machine and recommends a value for it. quick cuts
// the work to a token amount, for tests.
type bench func(w io.Writer, quick bool) (string, error)

var benches = map[string]bench{
	"wide-hash":          benchWideHash,
	"rebuild-sequential": benchRebuildSequential,
	"zlib-upto":          benchZlibUpto,
}

func benchNames() string {
	names := make([]string, 0, len(benches))
	for n := range benches {
		names = append(names, n)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

func (c *command) benchmark() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "benchmark NAME [--quick]",
		Short: "measure a tunable on this machine",
		Long: `Measure a tunable (wide-hash, rebuild-sequential, zlib-upto) on this machine; prints the
timings and the --tune setting they recommend.`,
	}
	quick := cmd.Flags().Bool("quick", false, "a token amount of work, for tests")
	cmd.RunE = c.run(func(args []string) error { return c.benchTunable(args, *quick) })
	cmd.AddCommand(c.benchIngest())
	return cmd
}

func (c *command) benchTunable(args []string, quick bool) error {
	if len(args) == 0 {
		return usageError{"benchmark takes a tunable (" + benchNames() + ") or ingest FILE"}
	}
	b, ok := benches[args[0]]
	if !ok {
		return usageError{fmt.Sprintf("no benchmark %q (%s, ingest)", args[0], benchNames())}
	}
	if len(args) != 1 {
		return usageError{"benchmark " + args[0] + " takes no arguments"}
	}
	v, err := b(c.stdout, quick)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stdout, "--tune %s=%s\n", args[0], v)
	return nil
}

// sample is plain text that compresses as configuration and map data do.
func sample(size int) []byte {
	var b bytes.Buffer
	for i := 0; b.Len() < size; i++ {
		fmt.Fprintf(&b, "<item id=\"%d\" name=\"res_%d\" value=\"%x\"/>\n", i, i*7, i*2654435761)
	}
	return b.Bytes()[:size]
}

// timeEach is how long f takes a call, over enough calls for about budget of work.
func timeEach(budget time.Duration, quick bool, f func() error) (time.Duration, error) {
	if err := f(); err != nil { // warm, and how long one takes
		return 0, err
	}
	t := time.Now()
	if err := f(); err != nil {
		return 0, err
	}
	n := 1
	if one := time.Since(t); !quick && one < budget {
		n = int(budget / max(one, time.Microsecond))
	}
	t = time.Now()
	for range n {
		if err := f(); err != nil {
			return 0, err
		}
	}
	return time.Since(t) / time.Duration(n), nil
}

func sizeName(n int64) string {
	switch {
	case n >= 1<<30 && n%(1<<30) == 0:
		return fmt.Sprintf("%dG", n>>30)
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%dM", n>>20)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%dK", n>>10)
	}
	return fmt.Sprint(n)
}

// benchWideHash: an object hashed alone goes faster across cores, but ingest hashes many at
// once, where one core each does more in all. Recommends the smallest size whose hashing
// alone across cores is at least twice one core's: where an object is large enough to be
// worth taking the cores for while others wait.
func benchWideHash(w io.Writer, quick bool) (string, error) {
	buf := sample(1 << 20)
	sizes := []int64{64 << 20, 256 << 20, 1 << 30, 4 << 30}
	if quick {
		sizes = []int64{4 << 20}
	}
	hashOnce := func(nh func() hash.Hash, size int64, streams int) float64 {
		t := time.Now()
		var wg sync.WaitGroup
		for range streams {
			wg.Go(func() {
				h := nh()
				for n := int64(0); n < size; n += int64(len(buf)) {
					h.Write(buf)
				}
				h.Sum(nil)
			})
		}
		wg.Wait()
		return float64(size*int64(streams)) / 1e9 / time.Since(t).Seconds()
	}
	one := func() hash.Hash { return zb.New() }
	wide := func() hash.Hash { return lb.New(32, nil) }
	cpus := runtime.GOMAXPROCS(0)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintf(tw, "size\talone, one core GB/s\talone, across cores GB/s\t%d at once, one core each GB/s\t\n", cpus)
	rec := ""
	for _, s := range sizes {
		o, x := hashOnce(one, s, 1), hashOnce(wide, s, 1)
		many := hashOnce(one, min(s, 256<<20), cpus)
		fmt.Fprintf(tw, "%s\t%.2f\t%.2f\t%.2f\t\n", sizeName(s), o, x, many)
		if rec == "" && x >= 2*o {
			rec = sizeName(s)
		}
	}
	tw.Flush()
	if rec == "" {
		rec = "0" // never worth it here
		fmt.Fprintln(w, "hashing across cores never doubled one core's speed: off")
	}
	return rec, nil
}

// benchRebuildSequential: a deflate stream of one frame is rebuilt on the calling thread or
// by a pool of a thread a core, whose start costs. Recommends the largest size the calling
// thread still rebuilds at least as fast.
func benchRebuildSequential(w io.Writer, quick bool) (string, error) {
	sizes := []int{1 << 10, 32 << 10, 256 << 10, 1 << 20, 4 << 20, 16 << 20}
	budget := 300 * time.Millisecond
	if quick {
		sizes, budget = []int{1 << 10}, 0
	}
	defer func(v int) { preflate.SequentialUpTo = v }(preflate.SequentialUpTo)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "size\tcalling thread\tpool\t")
	rec := "0"
	for _, size := range sizes {
		plain := sample(size)
		zs, err := izlib.Deflate(nil, plain, izlib.Params{Level: 6, WindowBits: -15, MemLevel: 8})
		if err != nil {
			return "", err
		}
		_, corr, _, err := preflate.Analyze(zs, 0)
		if err != nil {
			return "", err
		}
		run := func(seqUpTo int) (time.Duration, error) {
			preflate.SequentialUpTo = seqUpTo
			return timeEach(budget, quick, func() error {
				var out bytes.Buffer
				if _, err := preflate.Rebuild(bytes.NewReader(plain), bytes.NewReader(corr), &out); err != nil {
					return err
				}
				if !bytes.Equal(out.Bytes(), zs) {
					return fmt.Errorf("benchmark: a %d-byte stream rebuilt otherwise", size)
				}
				return nil
			})
		}
		seq, err := run(1 << 40)
		if err != nil {
			return "", err
		}
		pool, err := run(0)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(tw, "%s\t%v\t%v\t\n", sizeName(int64(size)), seq, pool)
		if seq <= pool {
			rec = sizeName(int64(size))
		}
	}
	tw.Flush()
	return rec, nil
}

// benchZlibUpto: a deflate stream zlib made is identified and rebuilt by zlib itself, with no
// corrections; one it did not costs a failed try before preflate. Recommends the largest size
// where identifying and rebuilding zlib's own stream beats preflate's analysis and rebuild.
func benchZlibUpto(w io.Writer, quick bool) (string, error) {
	sizes := []int{1 << 10, 4 << 10, 32 << 10, 256 << 10, 1 << 20, 4 << 20}
	budget := 300 * time.Millisecond
	if quick {
		sizes, budget = []int{1 << 10}, 0
	}
	p := izlib.Params{Level: 6, WindowBits: -15, MemLevel: 8}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "size\tzlib: identify+rebuild\tpreflate: analyze+rebuild\tanother encoder's: failed try\t")
	rec := "0"
	for _, size := range sizes {
		plain := sample(size)
		zs, err := izlib.Deflate(nil, plain, p)
		if err != nil {
			return "", err
		}
		var gb bytes.Buffer
		fw, _ := flate.NewWriter(&gb, 6)
		fw.Write(plain)
		fw.Close()
		gs := gb.Bytes()
		zlibWay, err := timeEach(budget, quick, func() error {
			if _, ok, err := izlib.Identify(zs, plain, izlib.Likely(-15)); err != nil || !ok {
				return fmt.Errorf("benchmark: zlib's own stream not identified: %v", err)
			}
			_, err := izlib.Deflate(nil, plain, p)
			return err
		})
		if err != nil {
			return "", err
		}
		_, corr, _, err := preflate.Analyze(zs, 0)
		if err != nil {
			return "", err
		}
		pfWay, err := timeEach(budget, quick, func() error {
			if _, _, _, err := preflate.Analyze(zs, 0); err != nil {
				return err
			}
			_, err := preflate.Rebuild(bytes.NewReader(plain), bytes.NewReader(corr), io.Discard)
			return err
		})
		if err != nil {
			return "", err
		}
		failed, err := timeEach(budget, quick, func() error {
			_, _, err := izlib.Identify(gs, plain, izlib.Likely(-15))
			return err
		})
		if err != nil {
			return "", err
		}
		fmt.Fprintf(tw, "%s\t%v\t%v\t%v\t\n", sizeName(int64(size)), zlibWay, pfWay, failed)
		if zlibWay < pfWay {
			rec = sizeName(int64(size))
		}
	}
	tw.Flush()
	return rec, nil
}

// benchIngest ingests a file into a fresh scratch store with the defaults and once per value
// of each --try, --runs times, each in a process of its own, and reports the range of its
// wall time, CPU and peak memory.
func (c *command) benchIngest() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ingest [--try NAME=V1,V2,...] [--runs N] [--scratch DIR] FILE",
		Short: "time ingest of FILE under several settings",
		Long: `Ingest FILE into a fresh store under DIR (the system's temp directory), each in a process
of its own: with the defaults and each --try value, N rounds of all (1); prints the range
of wall time, CPU and peak RSS.`,
	}
	// An array, not a slice: a value's own commas are its list.
	tries := cmd.Flags().StringArray("try", nil, "NAME=V1,V2,... values of a tunable to try")
	scratch := cmd.Flags().String("scratch", "", "where the scratch stores go")
	runs := cmd.Flags().Int("runs", 1, "rounds of all settings")
	cmd.RunE = c.run(func(args []string) error { return c.benchIngestFile(args, *tries, *scratch, *runs) })
	return cmd
}

func (c *command) benchIngestFile(args, tries []string, scratch string, runs int) error {
	if len(args) != 1 {
		return usageError{"benchmark ingest takes one FILE"}
	}
	if runs < 1 {
		return usageError{"--runs must be at least 1"}
	}
	file, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	if _, err := os.Stat(file); err != nil {
		return err
	}
	settings := []string{""} // the defaults
	for _, t := range tries {
		name, vals, ok := strings.Cut(t, "=")
		if !ok || vals == "" {
			return usageError{fmt.Sprintf("--try %q: want NAME=V1,V2,...", t)}
		}
		if !slices.ContainsFunc(tunables, func(x tunable) bool { return x.name == name }) {
			return usageError{fmt.Sprintf("--try: no tunable %q (%s)", name, tunableNames())}
		}
		for _, v := range strings.Split(vals, ",") {
			if _, err := parseTune(name + "=" + v); err != nil {
				return usageError{err.Error()}
			}
			settings = append(settings, name+"="+v)
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	type result struct {
		wall, user, sys []time.Duration
		rss             []int64
	}
	results := make([]result, len(settings))
	// Round by round, every setting once a round: load that comes and goes falls on all.
	for range runs {
		for i, set := range settings {
			dir, err := os.MkdirTemp(scratch, "reassemble-bench-*")
			if err != nil {
				return err
			}
			run := func(args ...string) (*os.ProcessState, time.Duration, error) {
				cmd := exec.CommandContext(c.ctx, self, append([]string{"--store", dir}, args...)...)
				// The child's settings are only those passed; a profile is the parent's alone.
				cmd.Env = append(os.Environ(), "REASSEMBLE_TUNE=", "REASSEMBLE_CPUPROFILE=")
				var errb bytes.Buffer
				cmd.Stderr = &errb
				t := time.Now()
				err := cmd.Run()
				if err != nil {
					err = fmt.Errorf("%v: %s", err, strings.TrimSpace(errb.String()))
				}
				return cmd.ProcessState, time.Since(t), err
			}
			_, _, err = run("init")
			var ps *os.ProcessState
			var wall time.Duration
			if err == nil {
				ingest := []string{"ingest", "--no-ref", file}
				if c.jobs > 0 {
					ingest = append([]string{"-j", fmt.Sprint(c.jobs)}, ingest...)
				}
				if set != "" {
					ingest = append([]string{"--tune", set}, ingest...)
				}
				ps, wall, err = run(ingest...)
			}
			os.RemoveAll(dir)
			if err != nil {
				return fmt.Errorf("benchmark ingest %s: %w", set, err)
			}
			r := &results[i]
			r.wall, r.user, r.sys = append(r.wall, wall), append(r.user, ps.UserTime()), append(r.sys, ps.SystemTime())
			r.rss = append(r.rss, peakRSS(ps))
		}
	}
	span := func(ds []time.Duration) string {
		lo, hi := fmt.Sprintf("%.1f", slices.Min(ds).Seconds()), fmt.Sprintf("%.1f", slices.Max(ds).Seconds())
		if lo == hi {
			return lo + "s"
		}
		return lo + "-" + hi + "s"
	}
	tw := tabwriter.NewWriter(c.stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "setting\twall\tuser\tsystem\tpeak RSS\t")
	for i, set := range settings {
		if set == "" {
			set = "defaults"
		}
		r := results[i]
		rss := "?"
		if m := slices.Max(r.rss); m >= 0 {
			rss = fmt.Sprintf("%d MB", m>>20)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t\n", set, span(r.wall), span(r.user), span(r.sys), rss)
	}
	return tw.Flush()
}

// peakRSS is a finished process's peak resident memory in bytes, -1 if unknown: Maxrss is
// bytes on macOS, KiB on Linux.
func peakRSS(ps *os.ProcessState) int64 {
	ru, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok {
		return -1
	}
	n := int64(ru.Maxrss)
	if runtime.GOOS != "darwin" {
		n <<= 10
	}
	return n
}
