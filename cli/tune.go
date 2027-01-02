package cli

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/ops/lzma"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
	"github.com/W-Floyd/go-reassemble/ops/xz"
	"github.com/W-Floyd/go-reassemble/ops/zipvfs"
	"github.com/W-Floyd/go-reassemble/ops/zstd"
)

// A tunable is a parameter whose best value depends on the machine or the data: set with
// --tune NAME=VALUE (or $REASSEMBLE_TUNE), measured with benchmark NAME where there is one. option gives an Archive
// option, or nil having set a process-wide one.
type tunable struct {
	name, doc, def string // def: for --help
	option         func(v string) (reassemble.Option, error)
}

// sizeOrZero reads a size, or 0.
func sizeOrZero(v string) (int64, error) {
	if v == "0" {
		return 0, nil
	}
	return parseSize(v)
}

var tunables = []tunable{
	{"anchor-cut", "pack diffs a pair only if its base holds at least this share of the target's anchors (see reassemble.DefaultAnchorCut); 0: every pair", "0.25",
		func(v string) (reassemble.Option, error) {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil || f < 0 || f > 1 {
				return nil, fmt.Errorf("anchor-cut %q: want a share from 0 to 1", v)
			}
			return reassemble.WithAnchorCut(f), nil
		}},
	{"anchor-min", "anchors a target needs before anchor-cut applies; a smaller one is always diffed", "16",
		func(v string) (reassemble.Option, error) {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("anchor-min %q: want a count", v)
			}
			return reassemble.WithAnchorMin(n), nil
		}},
	{"delta-chunks", "pack diffs targets this size and larger in chunks, each against a window of its base placed by anchors (see reassemble.DefaultChunkMin), and rechunks whole deltas it made before this was lowered; 0: whole", "16M",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			return reassemble.WithDeltaChunks(n), err
		}},
	{"delta-min", "pack makes deltas of blobs this size and larger (see reassemble.DefaultDeltaMin); smaller ones are still bases", "16K",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			return reassemble.WithDeltaMin(n), err
		}},
	{"progress-every", "how often long passes (pack, aliases, verify, an ingest of a large object) log their progress", "5s",
		func(v string) (reassemble.Option, error) {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				return nil, fmt.Errorf("progress-every %q: want a duration, such as 5s", v)
			}
			return reassemble.WithProgressEvery(d), nil
		}},
	{"wide-hash", "objects this size and larger are hashed across cores, smaller ones one core each; 0: all on one core", "1G",
		func(v string) (reassemble.Option, error) {
			if v == "0" {
				return reassemble.WithWideHash(0), nil
			}
			n, err := parseSize(v)
			return reassemble.WithWideHash(n), err
		}},
	{"alias-pin", "scratch space ingest keeps of decomposed objects for their aliases, and of split images' parts to join them, past which they are rebuilt", "64G",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			return reassemble.WithAliasPin(n), err
		}},
	{"rebuild-sequential", "deflate streams of one frame up to this size are rebuilt on one thread, larger ones by a pool of a thread a core", "1M",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			if err == nil {
				preflate.SetSequentialUpTo(n)
			}
			return nil, err
		}},
	{"build-cache", "disk kept of objects built whole for random reads, such as delta bases, once nothing reads them, for the next read; what is costliest to build for its size and most read stays", "2G",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			return reassemble.WithBuildCache(n), err
		}},
	{"copies", "disk for copies of objects too slow to rebuild as they are read, such as LZMA streams (see cache --help), within copies-min-free; 0: no more are made, all: no bound but that", "all",
		func(v string) (reassemble.Option, error) {
			if v == "all" {
				return reassemble.WithCopies(-1), nil
			}
			n, err := sizeOrZero(v)
			return reassemble.WithCopies(n), err
		}},
	{"copies-min-free", "share of the disk's space copies leave free, giving way to whatever else fills it", "0.1",
		func(v string) (reassemble.Option, error) {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil || f < 0 || f > 1 {
				return nil, fmt.Errorf("copies-min-free %q: want a share from 0 to 1", v)
			}
			return reassemble.WithCopiesMinFree(f), nil
		}},
	{"build-ahead", "memory the next inputs of a file built from parts may fill, built while the current one is read; 0: each built only when read", "256M",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			if err == nil {
				reassemble.SetBuildAhead(n)
			}
			return nil, err
		}},
	{"build-ahead-small", "bytes of small inputs, such as delta chunks, one file built from parts builds ahead, within build-ahead; more helps where delta bases are read from a slow disk, for more memory", "16M",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			if err == nil {
				reassemble.SetBuildAheadSmall(n)
			}
			return nil, err
		}},
	{"skip-gap", "bytes nothing wants, between those a build reads of an input itself built from blobs and delta chunks, that are not built; less builds less, in more reads", "1M",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			if err == nil {
				reassemble.SetSkipGap(n)
			}
			return nil, err
		}},
	{"skip-gap-op", "skip-gap within what an op costly to start midway builds, such as a deflate stream, where the larger of the two holds", "16M",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			if err == nil {
				reassemble.SetSkipGapOp(n)
			}
			return nil, err
		}},
	{"zipvfs-hold", "a ZIPVFS file whose plain database is built, not stored, is made reading it in order if the images it holds for their slots peak at most at this, else at random; 0: always at random", "1G",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			if err == nil {
				zipvfs.SetMaxHeld(n)
			}
			return nil, err
		}},
	{"preflate-workers", "groups of a large deflate stream analyzed at once, each from a block boundary; 0: the stream in order", "half the CPUs",
		func(v string) (reassemble.Option, error) {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("preflate-workers %q: want a count", v)
			}
			deflate.SetParallelWorkers(n)
			return nil, nil
		}},
	{"inflate-ahead", "plain text go-rapidgzip may decode ahead of its readers, all together: deflate and gzip analyses' and rankflate's; past it each decodes in turn", "1G",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			deflate.SetInflateAhead(n)
			return nil, err
		}},
	{"preflate-memory", "memory preflate's analyzers may take at once outside the Go heap, by estimate (up to 450 MB an analyzer, verifying); past it they wait", "16G",
		func(v string) (reassemble.Option, error) {
			n, err := parseSize(v)
			preflate.SetMemory(n)
			return nil, err
		}},
	{"lzma-memory", "memory a rebuild of LZMA streams may take past one encoder each, by estimate (about 11 dictionaries an encoder); less runs fewer at once", "8G",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			if err == nil {
				lzma.SetMemory(n)
			}
			return nil, err
		}},
	{"xz-memory", "memory searches for the encoder of .xz files may take, by estimate (some 200 MB for one of 30 MB at level 6), and rebuilds of them past one encoder each; past it searches wait, and a rebuild runs fewer encoders at once", "8G",
		func(v string) (reassemble.Option, error) {
			n, err := parseSize(v)
			if err == nil {
				xz.SetMemory(n)
			}
			return nil, err
		}},
	{"zstd-memory", "memory searches for the encoder of .zst files may take, by estimate (some 2 GB for one of 30 MB), and rebuilds of them past one job each; past it searches wait, and a rebuild runs fewer jobs at once", "8G",
		func(v string) (reassemble.Option, error) {
			n, err := parseSize(v)
			if err == nil {
				zstd.SetMemory(n)
			}
			return nil, err
		}},
	{"pass-memory", "memory the objects a rescan works on at once may take, by estimate (their own size, and what building them holds); past it the next waits, however many -j allows", "8G",
		func(v string) (reassemble.Option, error) {
			n, err := parseSize(v)
			return reassemble.WithPassMemory(n), err
		}},
	{"lzma-workers", "goroutines that search for matches ahead of each LZMA encoder at ingest, some 100 MB more an encoder; over 4 hardly help; 0: none", strconv.Itoa(lzma.DefaultWorkers),
		func(v string) (reassemble.Option, error) {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("lzma-workers %q: want a count", v)
			}
			lzma.SetWorkers(n)
			return nil, nil
		}},
	{"preflate-group", "plain text a group spans, about: it ends at the first block boundary past this; streams smaller than this are analyzed in order", "64M",
		func(v string) (reassemble.Option, error) {
			n, err := parseSize(v)
			if err == nil {
				deflate.SetParallelGroup(n)
			}
			return nil, err
		}},
	{"preflate-lead", "plain text a group's analysis parses before the group, warming up: at least 64K, past preflate's 33 KiB window", "4M",
		func(v string) (reassemble.Option, error) {
			n, err := parseSize(v)
			if err == nil && n < 64<<10 {
				err = fmt.Errorf("preflate-lead %s: under 64K, short of preflate's window", v)
			}
			if err == nil {
				deflate.SetParallelLead(n)
			}
			return nil, err
		}},
	{"zlib-upto", "deflate streams up to this size are tried as zlib's own, larger ones go to preflate; 0: none", "256K",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			if err == nil {
				deflate.SetZlibUpTo(n)
			}
			return nil, err
		}},
	{"proof-hold", "objects ingest may keep, provisional recipes stored beside them, until the aliases step proves them by a build, so as not to prove them as it analyzes (preflate, rankflate); 0: proven as analyzed", "64G",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			return reassemble.WithProofHold(n), err
		}},
	{"rankflate-from", "deflate streams this size and larger go to rankflate first, preflate if it fails, and smaller ones of 4 KiB and up if preflate refuses them; 0: none, 1: every stream (zlib-upto's still tried as zlib first)", "64M",
		func(v string) (reassemble.Option, error) {
			n, err := sizeOrZero(v)
			if err == nil {
				deflate.SetRankflateFrom(n)
			}
			return nil, err
		}},
}

// tuneHelp lists the tunables for --help: name, value, doc wrapped beside it, default.
func tuneHelp() string {
	const col, width = 32, 92
	var b strings.Builder
	for _, t := range tunables {
		arg := "N"
		if strings.ContainsAny(t.def[len(t.def)-1:], "KMG") {
			arg = "SIZE"
		}
		line := fmt.Sprintf("  %s %s", t.name, arg)
		for _, w := range strings.Fields(t.doc + " (default " + t.def + ")") {
			switch {
			case len(line) < col:
				line += strings.Repeat(" ", col-len(line)) + w
			case len(line)+1+len(w) > width:
				b.WriteString(line + "\n")
				line = strings.Repeat(" ", col) + w
			default:
				line += " " + w
			}
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}

// parseTune reads NAME=VALUE pairs, comma-separated, into the options they set; a later
// setting of a name wins.
func parseTune(specs ...string) ([]reassemble.Option, error) {
	set := map[string]reassemble.Option{}
	var order []string
	for _, spec := range specs {
		for _, kv := range strings.Split(spec, ",") {
			if kv = strings.TrimSpace(kv); kv == "" {
				continue
			}
			name, v, ok := strings.Cut(kv, "=")
			if !ok {
				return nil, fmt.Errorf("--tune %q: want NAME=VALUE", kv)
			}
			i := slices.IndexFunc(tunables, func(t tunable) bool { return t.name == name })
			if i < 0 {
				return nil, fmt.Errorf("--tune: no tunable %q (%s)", name, tunableNames())
			}
			o, err := tunables[i].option(v)
			if err != nil {
				return nil, fmt.Errorf("--tune %s: %w", name, err)
			}
			if o == nil {
				continue // process-wide, set
			}
			if _, ok := set[name]; !ok {
				order = append(order, name)
			}
			set[name] = o
		}
	}
	opts := make([]reassemble.Option, len(order))
	for i, n := range order {
		opts[i] = set[n]
	}
	return opts, nil
}

func tunableNames() string {
	names := make([]string, len(tunables))
	for i, t := range tunables {
		names[i] = t.name
	}
	return strings.Join(names, ", ")
}
