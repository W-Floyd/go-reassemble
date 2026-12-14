// Package cli is the reassemble command, as a function of a registry, so a consumer's
// binary with its own ops and analyzers is:
//
//	func main() {
//		reg := builtin.Registry()
//		reg.RegisterOp(vendorpkg.OpV1{})
//		cli.Main(reg)
//	}
package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/aes"
	"github.com/W-Floyd/go-reassemble/analyze/zipcrypto"
	"github.com/W-Floyd/go-reassemble/ops/blockmap"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/tree"
)

const usage = `usage: reassemble [-store DIR] [-secrets DIR] [-j N] [-tune NAME=VALUE,...] [-cpuprofile FILE] COMMAND [ARGS]

The store is -store, or $REASSEMBLE_STORE. -j is how many objects to work on at once
(default: one per CPU); a deflate stream holds a 64 MiB frame of it in memory at a time
(all of it, up to 1 GiB, if one block is larger). -tune, after $REASSEMBLE_TUNE, sets
parameters whose best value depends on the machine:
  wide-hash SIZE                objects of SIZE and more are hashed across cores, smaller
                                ones one core each (default 1G; 0: all on one core)
  alias-pin SIZE                scratch space ingest keeps of decomposed objects to take
                                their aliases from, past which they are rebuilt for them
                                (default 64G)
  rebuild-sequential SIZE       a deflate stream of one frame up to SIZE is rebuilt on one
                                thread, a larger one by a thread a core (default 1M)
  zlib-upto SIZE                deflate streams up to SIZE are tried as zlib's own, which
                                rebuild on one core; larger go to preflate (default 256K)
  zipvfs-hold SIZE              a ZIPVFS file is made reading its built plain database in
                                order if the images held for their slots peak at SIZE or
                                less, else reading it at random (default 1G; 0: at random)
-cpuprofile writes a Go CPU profile of
the command to FILE; time in preflate shows as its cgo calls. An OBJECT is a ref name, or
a digest: the store's identity hash as bare hex, or KIND:HEX for KIND id, the store's hash
(blake3 or sha256), or an alias kind (see aliases), or bare hex of 40, 32 or 128 digits
for SHA-1, MD5 or SHA-512. @SIZE after it matches only objects of that size: short
checksums (crc32, adler32, xxh32, crc32-bzip2, xxh64, crc64) collide, and an OBJECT
matching several is an error that lists them (crc32:cbf43926@9).

-secrets, or $REASSEMBLE_SECRETS, is a directory of AES keys and IVs to decrypt with on
ingest and rescan: hex files, an IV's name having the word "iv" (iv.dat, v2_iv.txt).
Files named with the word "password", "passwd" or "wordlist" list zip passwords, one a
line. A key or password that opens an object is kept in its recipe.

-search looks through a bounded space of passwords for a zip member once the lists and
dates fail: digits to -search-numeric-maxlen (10), then alphanumeric to -search-maxlen
(4). Off by default; a deflated member is held to a short length and 1 MiB.

  init [-hash blake3|sha256] [-aliases KINDS]
                                create a store naming objects by -hash (blake3; never
                                changed), computing the alias kinds -aliases lists (all)
  ingest (-ref NAME | -no-ref) [-keep-blobs] [-deltas] [-no-aliases] [-v] FILE...
                                store and decompose files; prints each one's identity hash;
                                -deltas: also make deltas, which pack makes otherwise;
                                computes the aliases of what it stores as it stores it,
                                on cores ingest leaves idle, unless -no-aliases
  aliases [-kinds KINDS] [-v]   compute the alias kinds objects lack, -j objects at once,
                                each read once (none for objects decomposing made up, such
                                as a database's decompressed pages); -kinds first sets the
                                store's kinds: a comma list, "all" or "none", of sha256
                                sha1 md5 sha512 git-sha1 git-sha256 s3-8m s3-16m dropbox
                                crc32 adler32 xxh64 xxh32 crc64 crc32-bzip2
  lookup DIGEST...              list every object with a digest: identity hash and size
  get [-o OUT] OBJECT           rebuild an object, verified; stdout by default
  verify [-all] [-aliases] [OBJECT...]
                                rebuild and check the identity hash and size; -aliases:
                                the aliases recorded too; -all: every ref
  rescan [-no-aliases] [-v]     decompose stored blobs with the current analyzers; the
                                objects it stores get their aliases as ingest's do
  pack [-v] [-mem SIZE]         store blobs as deltas of other releases' files, -j at
                                once; a blob is searched again only once its bases change;
                                -mem bounds the memory diffs hold at once (default 4G):
                                more runs more large pairs side by side; -v logs each pair
                                and, every 30s, progress with an estimated end
  gc [-prune-recipes] [-dry-run] [-v]
                                remove objects no ref reaches; -prune-recipes
                                first drops recipes a cheaper one makes redundant
  recipe OBJECT                 print the recipes for an object
  views OBJECT                  list what analyzers decoded from an object without a way
                                back: identity hash, size, name and analyzer of each view
  ref [NAME [OBJECT]]           list refs, show one, or set one
  tree [DIR | -rm DIR | -n DIR [REF...]]
                                list the trees kept, or keep DIR as one: every ref laid
                                out for browsing, a container as a directory, a blob the
                                store keeps as a file hard-linked to it (".zst" if
                                compressed; DIR must be on the store's filesystem), others
                                (small blobs, deltas) written once and their repeats
                                linked; ingest -ref, ref, pack, gc and rescan update it.
                                -rm: stop keeping DIR (its files stay); -n: write nothing,
                                count files and log name clashes. Files are the store's:
                                never chmod and edit one
  ops                           list registered ops and analyzers
  benchmark NAME [-quick]       measure a tunable (wide-hash, rebuild-sequential, zlib-upto)
                                on this machine; prints the timings and the -tune setting
                                they recommend
  benchmark ingest [-try NAME=V1,V2,...] [-runs N] [-scratch DIR] FILE
                                ingest FILE into a fresh store under DIR (the system's temp
                                directory), each in a process of its own: with the defaults
                                and each -try value, N rounds of all (1); prints the range
                                of wall time, CPU and peak RSS
  debug blockmap map IMAGE FILESDIR OUT.json
  debug blockmap build MAP.json FILESDIR OUT
                                experiment with block maps on files outside a store
`

// aesPriority puts decryption last: it only takes what looks like noise to the rest.
const aesPriority = 10

// Main runs the command line and exits.
func Main(reg *reassemble.Registry) {
	if err := Run(context.Background(), reg, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		var u usageError
		if errors.As(err, &u) {
			fmt.Fprint(os.Stderr, usage)
			if u.msg != "" {
				fmt.Fprintln(os.Stderr, "\nreassemble:", u.msg)
			}
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, "reassemble:", err)
		os.Exit(1)
	}
}

type usageError struct{ msg string }

func (u usageError) Error() string { return "usage: " + u.msg }

// Run is Main without exiting, for tests.
func Run(ctx context.Context, reg *reassemble.Registry, args []string, stdout, stderr io.Writer) error {
	g := flag.NewFlagSet("reassemble", flag.ContinueOnError)
	g.SetOutput(io.Discard)
	storeDir := g.String("store", os.Getenv("REASSEMBLE_STORE"), "")
	secretsDir := g.String("secrets", os.Getenv("REASSEMBLE_SECRETS"), "")
	jobs := g.Int("j", 0, "")
	tune := g.String("tune", "", "")
	cpuProfile := g.String("cpuprofile", "", "")
	search := g.Bool("search", false, "")
	searchMaxLen := g.Int("search-maxlen", zipcrypto.DefaultSearch.MaxLen, "")
	searchNumericMaxLen := g.Int("search-numeric-maxlen", zipcrypto.DefaultSearch.NumericMaxLen, "")
	if err := g.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if *cpuProfile != "" {
		f, err := os.Create(*cpuProfile)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := pprof.StartCPUProfile(f); err != nil {
			return err
		}
		defer pprof.StopCPUProfile()
	}
	var passwords []string
	if *secretsDir != "" {
		secrets, err := aes.LoadSecrets(*secretsDir)
		if err != nil {
			return fmt.Errorf("secrets: %w", err)
		}
		if passwords, err = zipcrypto.LoadPasswords(*secretsDir); err != nil {
			return fmt.Errorf("secrets: %w", err)
		}
		if len(secrets) == 0 && len(passwords) == 0 {
			return fmt.Errorf("secrets: no keys or password lists in %s", *secretsDir)
		}
		if len(secrets) > 0 {
			reg = reg.Clone()
			if err := reg.RegisterAnalyzer(aes.New(reg, secrets), aesPriority); err != nil {
				return err
			}
		}
	}
	if len(passwords) > 0 || *search {
		var sr *zipcrypto.Search
		if *search {
			b := *zipcrypto.DefaultSearch
			b.MaxLen, b.NumericMaxLen = *searchMaxLen, *searchNumericMaxLen
			sr = &b
		}
		reg = reg.Clone()
		za := zipcrypto.New(reg, passwords)
		za.Search = sr
		if err := reg.ReplaceAnalyzer(za); err != nil {
			if err := reg.RegisterAnalyzer(za, aesPriority); err != nil {
				return err
			}
		}
	}
	args = g.Args()
	if len(args) == 0 {
		return usageError{}
	}
	cmd, args := args[0], args[1:]
	tuned, err := parseTune(os.Getenv("REASSEMBLE_TUNE"), *tune)
	if err != nil {
		return usageError{err.Error()}
	}
	c := &command{ctx: ctx, reg: reg, storeDir: *storeDir, jobs: *jobs, tuned: tuned, stdout: stdout, stderr: stderr}
	defer func() {
		if c.st != nil {
			c.st.Close()
		}
	}()
	switch cmd {
	case "init":
		return c.init(args)
	case "ingest":
		return c.ingest(args)
	case "aliases":
		return c.aliases(args)
	case "lookup":
		return c.lookup(args)
	case "get":
		return c.get(args)
	case "verify":
		return c.verify(args)
	case "rescan":
		return c.rescan(args)
	case "pack":
		return c.pack(args)
	case "gc":
		return c.gc(args)
	case "recipe":
		return c.recipe(args)
	case "views":
		return c.views(args)
	case "ref":
		return c.ref(args)
	case "tree":
		return c.tree(args)
	case "ops":
		return c.ops(args)
	case "debug":
		return c.debug(args)
	case "benchmark":
		return c.benchmark(args)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return nil
	}
	return usageError{fmt.Sprintf("unknown command %q", cmd)}
}

type command struct {
	ctx            context.Context
	reg            *reassemble.Registry
	storeDir       string
	jobs           int                 // -j; 0 is the archive's default
	tuned          []reassemble.Option // -tune
	stdout, stderr io.Writer
	st             *fsstore.Store // opened by open, closed when the command ends
}

func (c *command) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func (c *command) parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return usageError{fs.Name() + ": " + err.Error()}
	}
	return nil
}

func (c *command) open(opts ...reassemble.Option) (*fsstore.Store, *reassemble.Archive, error) {
	if c.storeDir == "" {
		return nil, nil, usageError{"no store: pass -store DIR or set REASSEMBLE_STORE"}
	}
	st, err := fsstore.Open(c.storeDir)
	if err != nil {
		return nil, nil, err
	}
	c.st = st
	if err := c.rebase(st); err != nil {
		return nil, nil, err
	}
	opts = append([]reassemble.Option{reassemble.WithTool("reassemble")}, opts...)
	if c.jobs > 0 {
		opts = append(opts, reassemble.WithConcurrency(c.jobs))
	}
	opts = append(opts, c.tuned...)
	return st, reassemble.New(st, c.reg, opts...), nil
}

// resolve turns an OBJECT argument into one hash.
func (c *command) resolve(st *fsstore.Store, arg string) (reassemble.Hash, error) {
	if d, err := reassemble.ParseDigest(arg); err == nil {
		hs, err := st.Lookup(d)
		if err != nil {
			return reassemble.Hash{}, err
		}
		switch len(hs) {
		case 0:
			return reassemble.Hash{}, fmt.Errorf("%w: %s", reassemble.ErrNotFound, d)
		case 1:
			return hs[0], nil
		}
		names := make([]string, len(hs))
		for i, h := range hs {
			names[i] = h.String()
		}
		return reassemble.Hash{}, fmt.Errorf("%s matches %d objects, name one by its identity hash: %s", d, len(hs), strings.Join(names, ", "))
	}
	return st.Ref(arg)
}

func (c *command) init(args []string) error {
	fs := c.flags("init")
	hash := fs.String("hash", string(reassemble.DefaultHash), "")
	kinds := fs.String("aliases", "all", "")
	if err := c.parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{"init takes no arguments"}
	}
	if c.storeDir == "" {
		return usageError{"no store: pass -store DIR or set REASSEMBLE_STORE"}
	}
	h, err := reassemble.ParseHashAlgo(*hash)
	if err != nil {
		return usageError{err.Error()}
	}
	ks, err := reassemble.ParseAliasKinds(*kinds)
	if err != nil {
		return usageError{err.Error()}
	}
	_, statErr := os.Stat(filepath.Join(c.storeDir, "store.db"))
	st, err := fsstore.InitWith(c.storeDir, fsstore.Settings{Hash: h, Aliases: ks})
	if err != nil {
		return err
	}
	if errors.Is(statErr, os.ErrNotExist) { // a new store has no older versions' records
		err = st.MarkRebased(c.reg.Rebases())
	} else {
		err = c.rebase(st)
	}
	return errors.Join(err, st.Close())
}

// rebase applies the version resets st has not had (Registry.AddRebases), logging each.
func (c *command) rebase(st *fsstore.Store) error {
	reps, err := st.Rebase(c.reg.Rebases())
	for _, r := range reps {
		fmt.Fprintf(c.stderr, "store: rebased %s: %d recipes, %d tried, %d views renamed; %d tried, %d views of other versions dropped\n",
			r.Rebase, r.Recipes, r.Tried, r.Views, r.DroppedTried, r.DroppedVs)
	}
	return err
}

func (c *command) ingest(args []string) error {
	fs := c.flags("ingest")
	ref := fs.String("ref", "", "")
	noRef := fs.Bool("no-ref", false, "")
	keep := fs.Bool("keep-blobs", false, "")
	deltas := fs.Bool("deltas", false, "")
	noAliases := fs.Bool("no-aliases", false, "")
	verbose := fs.Bool("v", false, "")
	if err := c.parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() == 0 || (*ref != "" && fs.NArg() != 1) {
		return usageError{"ingest takes files, and -ref only with one"}
	}
	// A ref is what gc keeps an object by, so ingesting without one must be deliberate.
	if (*ref != "") == *noRef {
		return usageError{"ingest needs -ref NAME, or -no-ref to store it unreferenced"}
	}
	opts := []reassemble.Option{reassemble.WithKeepBlobs(*keep), reassemble.WithDeltas(*deltas), reassemble.WithIngestAliases(!*noAliases)}
	if *verbose {
		opts = append(opts, reassemble.WithLog(func(format string, a ...any) { fmt.Fprintf(c.stderr, format+"\n", a...) }))
	}
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	// Each file's alias work finishes after the files that follow it are ingested, so a
	// large file's SHA-256 (one core's work) overlaps the next file's read; all are waited for
	// before the command returns.
	type pending struct {
		path string
		f    *os.File
		d    reassemble.Digests
		wait func() error
	}
	var waits []pending
	finish := func(p pending) error {
		err := p.wait()
		// The ingest took its new objects' aliases; this takes what it reached already stored
		// without them.
		if err == nil && !*noAliases {
			var rep reassemble.AliasReport
			rep, err = a.AliasesFrom(c.ctx, []reassemble.Hash{p.d.ID}, map[reassemble.Hash]io.ReaderAt{p.d.ID: p.f})
			if *verbose {
				fmt.Fprintf(c.stderr, "%s: aliases of %d objects (%d bytes) in %s\n", p.path, rep.Objects, rep.Bytes, rep.Elapsed.Round(time.Millisecond))
			}
		}
		p.f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", p.path, err)
		}
		return nil
	}
	defer func() {
		for _, p := range waits { // after an error: let the rest finish, quietly
			p.wait()
			p.f.Close()
		}
	}()
	for _, p := range fs.Args() {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		start := time.Now()
		d, wait, err := a.IngestDeferred(c.ctx, f, reassemble.Hint{Path: filepath.Base(p)}) // a file as it is: read at offsets, not spooled
		if err == nil && *ref != "" {
			err = st.SetRef(*ref, d.ID)
		}
		if err != nil {
			wait()
			f.Close()
			return fmt.Errorf("%s: %w", p, err)
		}
		fmt.Fprintf(c.stdout, "%s  %s\n", d.ID, p)
		if *verbose {
			fmt.Fprintf(c.stderr, "%s: %d bytes in %s\n", p, d.Size, time.Since(start).Round(time.Millisecond))
		}
		waits = append(waits, pending{p, f, d, wait})
	}
	for len(waits) > 0 {
		p := waits[0]
		waits = waits[1:]
		if err := finish(p); err != nil {
			return err
		}
	}
	if *ref == "" {
		return nil
	}
	return c.syncTrees(st, a, tree.Refs)
}

func (c *command) aliases(args []string) error {
	fs := c.flags("aliases")
	kinds := fs.String("kinds", "", "")
	verbose := fs.Bool("v", false, "")
	if err := c.parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{"aliases takes no arguments"}
	}
	var opts []reassemble.Option
	if *verbose {
		opts = append(opts, reassemble.WithLog(func(format string, a ...any) { fmt.Fprintf(c.stderr, format+"\n", a...) }))
	}
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	if *kinds != "" {
		ks, err := reassemble.ParseAliasKinds(*kinds)
		if err != nil {
			return usageError{err.Error()}
		}
		if err := st.SetAliasKinds(ks); err != nil {
			return err
		}
	}
	rep, err := a.Aliases(c.ctx)
	fmt.Fprintf(c.stdout, "%d objects read (%d bytes), %d aliases added, %d failed, %s\n",
		rep.Objects, rep.Bytes, rep.Added, rep.Failed, rep.Elapsed.Round(time.Millisecond))
	return err
}

func (c *command) lookup(args []string) error {
	if len(args) == 0 {
		return usageError{"lookup takes digests"}
	}
	st, a, err := c.open()
	if err != nil {
		return err
	}
	missing := 0
	for _, arg := range args {
		d, err := reassemble.ParseDigest(arg)
		if err != nil {
			return usageError{err.Error()}
		}
		hs, err := st.Lookup(d)
		if err != nil {
			return err
		}
		if len(hs) == 0 {
			missing++
			fmt.Fprintf(c.stderr, "%s: not found\n", d)
		}
		if len(hs) > 1 {
			fmt.Fprintf(c.stderr, "%s: %d objects\n", d, len(hs))
		}
		for _, h := range hs {
			size, err := a.Size(h)
			if err != nil {
				return err
			}
			fmt.Fprintf(c.stdout, "%s  %d  %s\n", h, size, d)
			vs, err := a.ViewsOf(h)
			if err != nil {
				return err
			}
			for _, v := range vs {
				fmt.Fprintf(c.stdout, "  view %q of %s, by %s\n", v.Name, v.Of, v.By)
			}
		}
	}
	if missing > 0 {
		return fmt.Errorf("%d of %d not found", missing, len(args))
	}
	return nil
}

func (c *command) get(args []string) error {
	fs := c.flags("get")
	out := fs.String("o", "", "")
	if err := c.parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError{"get takes one object"}
	}
	st, a, err := c.open()
	if err != nil {
		return err
	}
	h, err := c.resolve(st, fs.Arg(0))
	if err != nil {
		return err
	}
	if *out == "" {
		w := bufio.NewWriterSize(c.stdout, 1<<20)
		if err := a.Build(c.ctx, h, w); err != nil {
			return err
		}
		return w.Flush()
	}
	// Build into a temporary file and rename, so OUT never holds unverified bytes.
	f, err := os.CreateTemp(filepath.Dir(*out), ".reassemble-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	w := bufio.NewWriterSize(f, 1<<20)
	err = a.Build(c.ctx, h, w)
	if err == nil {
		err = w.Flush()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), *out)
}

func (c *command) verify(args []string) error {
	fs := c.flags("verify")
	all := fs.Bool("all", false, "")
	aliases := fs.Bool("aliases", false, "")
	if err := c.parse(fs, args); err != nil {
		return err
	}
	if *all == (fs.NArg() > 0) {
		return usageError{"verify takes objects, or -all"}
	}
	st, a, err := c.open()
	if err != nil {
		return err
	}
	targets := map[string]reassemble.Hash{}
	if *all {
		if targets, err = st.Refs(); err != nil {
			return err
		}
	} else {
		for _, arg := range fs.Args() {
			h, err := c.resolve(st, arg)
			if err != nil {
				return err
			}
			targets[arg] = h
		}
	}
	// Each object once, several at once: refs often share one, and one build seldom keeps
	// more than a core busy. Each build holds up to a deflate frame or a delta's base.
	jobs := c.jobs
	if jobs <= 0 {
		jobs = min(runtime.GOMAXPROCS(0), 8)
	}
	errs := map[reassemble.Hash]error{}
	for _, h := range targets {
		errs[h] = nil
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, jobs)
	for _, h := range slices.Collect(maps.Keys(errs)) {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			_, err := a.Verify(c.ctx, h, *aliases)
			mu.Lock()
			errs[h] = err
			mu.Unlock()
		})
	}
	wg.Wait()
	failed := 0
	for _, name := range slices.Sorted(maps.Keys(targets)) {
		h := targets[name]
		if err := errs[h]; err != nil {
			failed++
			fmt.Fprintf(c.stdout, "FAIL  %s  %s: %v\n", h, name, err)
			continue
		}
		fmt.Fprintf(c.stdout, "ok    %s  %s\n", h, name)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d failed", failed, len(targets))
	}
	return nil
}

func (c *command) pack(args []string) error {
	fs := c.flags("pack")
	verbose := fs.Bool("v", false, "")
	mem := fs.String("mem", "", "")
	if err := c.parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{"pack takes no arguments"}
	}
	var opts []reassemble.Option
	if *mem != "" {
		n, err := parseSize(*mem)
		if err != nil {
			return usageError{"pack -mem: " + err.Error()}
		}
		opts = append(opts, reassemble.WithDeltaMemory(n))
	}
	if *verbose {
		// Timed, so a long pack's log shows its pace.
		opts = append(opts, reassemble.WithLog(func(format string, a ...any) {
			fmt.Fprintf(c.stderr, "%s "+format+"\n", append([]any{time.Now().Format(time.TimeOnly)}, a...)...)
		}))
	}
	// Pack's heap is mostly large buffers without pointers, cheap to collect often: at the
	// default GOGC it grew to twice the delta memory budget (7.5 GB against 4 GiB, live
	// under 4), at 10 to as much as the budget, in the same time.
	if os.Getenv("GOGC") == "" {
		defer debug.SetGCPercent(debug.SetGCPercent(10))
	}
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	rep, err := a.Pack(c.ctx)
	fmt.Fprintf(c.stdout, "%d blobs tried, %d already tried against the same bases, %d stored as deltas, %d bytes freed for %d bytes of deltas, %s\n",
		rep.Tried, rep.Skipped, rep.Deltas, rep.Freed, rep.Added, rep.Elapsed.Round(time.Millisecond))
	fmt.Fprintf(c.stdout, "cascade: %d sized out, %d screened out (%d candidates dropped), %d probed out, %d encoded; at most %d MB budgeted at once\n",
		rep.Sized, rep.Screened, rep.Dropped, rep.Probed, rep.Encoded, rep.MemoryPeak>>20)
	if err != nil {
		return err
	}
	return c.syncTrees(st, a, tree.Storage)
}

func (c *command) rescan(args []string) error {
	fs := c.flags("rescan")
	noAliases := fs.Bool("no-aliases", false, "")
	verbose := fs.Bool("v", false, "")
	if err := c.parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{"rescan takes no arguments"}
	}
	opts := []reassemble.Option{reassemble.WithIngestAliases(!*noAliases)}
	if *verbose {
		opts = append(opts, reassemble.WithLog(func(format string, a ...any) { fmt.Fprintf(c.stderr, format+"\n", a...) }))
	}
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	start := time.Now()
	rep, err := a.Rescan(c.ctx)
	fmt.Fprintf(c.stdout, "%d blobs tried, %d decomposed, %d already tried, %d revised, %d bytes freed, %s\n",
		rep.Tried, rep.Decomposed, rep.Skipped, rep.Revised, rep.Freed, time.Since(start).Round(time.Millisecond))
	if err != nil {
		return err
	}
	return c.syncTrees(st, a, tree.Full)
}

func (c *command) gc(args []string) error {
	fs := c.flags("gc")
	prune := fs.Bool("prune-recipes", false, "")
	dry := fs.Bool("dry-run", false, "")
	verbose := fs.Bool("v", false, "")
	if err := c.parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{"gc takes no arguments"}
	}
	var opts []reassemble.Option
	if *verbose {
		opts = append(opts, reassemble.WithLog(func(format string, a ...any) { fmt.Fprintf(c.stderr, format+"\n", a...) }))
	}
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	start := time.Now()
	rep, err := a.GC(c.ctx, reassemble.GCOptions{PruneRecipes: *prune, DryRun: *dry})
	verb := "removed"
	if *dry {
		verb = "would be removed"
	}
	if *prune {
		fmt.Fprintf(c.stdout, "%d dominated recipes of %d objects %s\n", rep.Pruned, rep.Thinned, verb)
	}
	fmt.Fprintf(c.stdout, "%d unreferenced objects (%d recipes, %d blob bytes) %s, %s\n",
		rep.Swept, rep.SweptRecipes, rep.Freed, verb, time.Since(start).Round(time.Millisecond))
	if err != nil || *dry {
		return err
	}
	return c.syncTrees(st, a, tree.Storage)
}

func (c *command) views(args []string) error {
	if len(args) != 1 {
		return usageError{"views takes one object"}
	}
	st, a, err := c.open()
	if err != nil {
		return err
	}
	h, err := c.resolve(st, args[0])
	if err != nil {
		return err
	}
	vs, err := a.Views(h)
	if err != nil {
		return err
	}
	for _, v := range vs {
		size, err := a.Size(v.ID)
		if err != nil {
			return err
		}
		fmt.Fprintf(c.stdout, "%s  %d  %s  %s\n", v.ID, size, v.Name, v.By)
	}
	return nil
}

func (c *command) recipe(args []string) error {
	if len(args) != 1 {
		return usageError{"recipe takes one object"}
	}
	st, _, err := c.open()
	if err != nil {
		return err
	}
	h, err := c.resolve(st, args[0])
	if err != nil {
		return err
	}
	rs, err := st.Recipes(h)
	if err != nil {
		return err
	}
	if size, err := st.BlobSize(h); err == nil {
		fmt.Fprintf(c.stdout, "# %s is stored as a %d-byte blob\n", h, size)
	}
	if len(rs) == 0 {
		fmt.Fprintf(c.stdout, "# %s has no recipes\n", h)
	}
	for _, r := range rs {
		b, err := r.Encode()
		if err != nil {
			return err
		}
		var pretty bytes.Buffer
		json.Indent(&pretty, b, "", "  ")
		fmt.Fprintln(c.stdout, pretty.String())
	}
	return nil
}

func (c *command) ref(args []string) error {
	st, a, err := c.open()
	if err != nil {
		return err
	}
	switch len(args) {
	case 0:
		refs, err := st.Refs()
		if err != nil {
			return err
		}
		for _, name := range slices.Sorted(maps.Keys(refs)) {
			fmt.Fprintf(c.stdout, "%s  %s\n", refs[name], name)
		}
		return nil
	case 1:
		h, err := st.Ref(args[0])
		if err != nil {
			return err
		}
		fmt.Fprintln(c.stdout, h)
		return nil
	case 2:
		h, err := c.resolve(st, args[1])
		if err != nil {
			return err
		}
		if err := st.SetRef(args[0], h); err != nil {
			return err
		}
		return c.syncTrees(st, a, tree.Refs)
	}
	return usageError{"ref takes at most a name and an object"}
}

func (c *command) ops(args []string) error {
	if len(args) != 0 {
		return usageError{"ops takes no arguments"}
	}
	for _, op := range c.reg.Ops() {
		fmt.Fprintf(c.stdout, "op        %s\n", op.ID())
	}
	for _, an := range c.reg.Analyzers() {
		fmt.Fprintf(c.stdout, "analyzer  %s\n", an.ID())
	}
	return nil
}

func (c *command) debug(args []string) error {
	if len(args) == 5 && args[0] == "blockmap" && args[1] == "map" {
		return debugMap(args[2], args[3], args[4], c.stderr)
	}
	if len(args) == 5 && args[0] == "blockmap" && args[1] == "build" {
		return debugBuild(c.ctx, args[2], args[3], args[4])
	}
	return usageError{"debug blockmap map IMAGE FILESDIR OUT.json | debug blockmap build MAP.json FILESDIR OUT"}
}

// debugMapFile is the debug commands' map: blockmap@1's params plus its inputs as paths.
type debugMapFile struct {
	Size      int64          `json:"size"`
	BlockSize int64          `json:"block_size"`
	Sources   []string       `json:"sources"`
	Runs      []blockmap.Run `json:"runs"`
}

func debugMap(image, dir, out string, stderr io.Writer) error {
	start := time.Now()
	var sources []blockmap.Source
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		sources = append(sources, blockmap.Source{ID: rel, Open: func() (io.ReadCloser, error) { return os.Open(p) }})
		return nil
	})
	if err != nil {
		return err
	}
	img, err := os.Open(image)
	if err != nil {
		return err
	}
	defer img.Close()
	runs, size, err := blockmap.Map(img, sources, blockmap.DefaultBlockSize)
	if err != nil {
		return err
	}
	m := debugMapFile{Size: size, BlockSize: blockmap.DefaultBlockSize, Runs: runs}
	for _, s := range sources {
		m.Sources = append(m.Sources, s.ID)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var mapped int64
	for _, r := range runs {
		mapped += r.Count
	}
	fmt.Fprintf(stderr, "%d files, %d runs, %.1f%% of blocks from files, %d B map, %s\n",
		len(sources), len(runs), 100*float64(mapped)/float64(max(1, size/blockmap.DefaultBlockSize)), len(b), time.Since(start).Round(time.Millisecond))
	return os.WriteFile(out, b, 0o644)
}

func debugBuild(ctx context.Context, mapPath, dir, out string) error {
	b, err := os.ReadFile(mapPath)
	if err != nil {
		return err
	}
	var m debugMapFile
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 4<<20)
	open := map[int64]*os.File{}
	defer func() {
		for _, f := range open {
			f.Close()
		}
	}()
	err = blockmap.Build(ctx, w, m.Size, m.BlockSize, m.Runs, func(i int64) (io.ReaderAt, error) {
		if f, ok := open[i]; ok {
			return f, nil
		}
		f, err := os.Open(filepath.Join(dir, m.Sources[i]))
		open[i] = f
		return f, err
	})
	if err == nil {
		err = w.Flush()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// parseSize reads a byte count, with an optional K, M, G or T suffix (powers of 1024).
func parseSize(s string) (int64, error) {
	mul := int64(1)
	if n := len(s); n > 0 {
		switch strings.ToUpper(s[n-1:]) {
		case "K":
			mul = 1 << 10
		case "M":
			mul = 1 << 20
		case "G":
			mul = 1 << 30
		case "T":
			mul = 1 << 40
		}
		if mul > 1 {
			s = s[:n-1]
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 || v > (1<<62)/mul {
		return 0, fmt.Errorf("%q is not a size", s)
	}
	return v * mul, nil
}
