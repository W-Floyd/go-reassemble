// Package cli is the reassemble command, as a function of a registry, so a consumer's
// binary with its own ops and analyzers is:
//
//	func main() {
//		reg := builtin.Registry()
//		if err := reg.RegisterOp(vendorpkg.OpV1{}); err != nil {
//			log.Fatal(err)
//		}
//		cli.Main(reg, cli.WithName("mytool"))
//	}
package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/aerith"
	"github.com/W-Floyd/go-reassemble/analyze/aes"
	"github.com/W-Floyd/go-reassemble/analyze/zipcrypto"
	"github.com/W-Floyd/go-reassemble/ops/blockmap"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/tree"
)

// rootLong is the root command's help, {name} and {ENV} standing for the command's name and
// its variables' prefix.
var rootLong = `{name} stores files as the content they hold, once, and rebuilds each byte-exact
on demand.

Every global flag may instead be set in the environment as {ENV}_ and its name, upper
case, dashes as underscores ({ENV}_STORE, {ENV}_JOBS, {ENV}_SEARCH_MAXLEN);
a flag given wins over its variable. --tune is applied after ${ENV}_TUNE: a later
setting of a name wins.

The store is --store. -j is how many objects to work on at once (default: one per CPU); a
deflate stream holds a 64 MiB frame of it in memory at a time (all of it, up to 1 GiB, if
one block is larger). --tune sets parameters whose best value depends on the machine:
` + tuneHelp() + `--effort is how far ingest and rescan decompose: full (the default) as far as they can;
expose finds every real file (archives' members, streams' plain text, decryptions) but
leaves whole what only saves space when decomposed (ZIPVFS map databases); store keeps
files as they are. compact does later what a lesser effort left.
--log FILE appends what commands log to FILE (all of it, as -v would), and --log-format
json makes it JSON Lines: per-object messages, a "phase" record as each long pass starts,
and every 5s (--tune progress-every) a "progress" record (done and total bytes, objects stored, peak memory, time
left). status FILE shows a running command's last progress.
--cpuprofile writes a Go CPU profile of the command to FILE; time in preflate shows as its
cgo calls. --debug-addr serves a running command's profiles (/debug/pprof/, samples labeled
by analyzer and op) and its tasks (/debug/vars) at [HOST:]PORT, host 127.0.0.1 unless given:
reach it through an SSH tunnel. Its CPU profile fails while --cpuprofile is writing one.

An OBJECT is a ref name, or a digest: the store's identity hash as bare hex, or
KIND:HEX for KIND id, the store's hash (blake3 or sha256), or an alias kind (see aliases),
or bare hex of 40, 32 or 128 digits for SHA-1, MD5 or SHA-512. @SIZE after it matches only
objects of that size: short checksums (crc32, adler32, xxh32, crc32-bzip2, xxh64, crc64)
collide, and an OBJECT matching several is an error that lists them (crc32:cbf43926@9).

--secrets is a directory of AES keys and IVs to decrypt with on ingest and rescan: hex
files, an IV's name having the word "iv" (iv.dat, v2_iv.txt). Files named with the word
"password", "passwd" or "wordlist" list zip passwords, one a line. A key or password that
opens an object is kept in its recipe.

--search looks through a bounded space of passwords for a zip member once the lists and
dates fail: digits to --search-numeric-maxlen (10), then alphanumeric to --search-maxlen
(4). Off by default; a deflated member is held to a short length and 1 MiB.`

// aesPriority puts decryption last: it only takes what looks like noise to the rest.
const aesPriority = 10

// Main runs the command line and exits.
func Main(reg *reassemble.Registry, opts ...Option) {
	cmd, err := run(context.Background(), reg, os.Args[1:], os.Stdout, os.Stderr, opts)
	if err != nil {
		var u usageError
		if errors.As(err, &u) {
			cmd.SetOut(os.Stderr)
			cmd.Help()
			if u.msg != "" {
				fmt.Fprintf(os.Stderr, "\n%s: %s\n", cmd.Root().Name(), u.msg)
			}
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "%s: %v\n", cmd.Root().Name(), err)
		os.Exit(1)
	}
}

type usageError struct{ msg string }

func (u usageError) Error() string { return "usage: " + u.msg }

// Run is Main without exiting, for tests.
func Run(ctx context.Context, reg *reassemble.Registry, args []string, stdout, stderr io.Writer, opts ...Option) error {
	_, err := run(ctx, reg, args, stdout, stderr, opts)
	return err
}

// run also returns the command that ran, whose help a usage error prints.
func run(ctx context.Context, reg *reassemble.Registry, args []string, stdout, stderr io.Writer, opts []Option) (*cobra.Command, error) {
	c := &command{ctx: ctx, reg: reg, name: defaultName, stdout: stdout, stderr: stderr}
	for _, o := range opts {
		o(c)
	}
	root := &cobra.Command{
		Use:     c.name,
		Short:   "store files as the content they hold, and rebuild them byte-exact",
		Long:    strings.NewReplacer("{name}", c.name, "{ENV}_", c.env("")).Replace(rootLong),
		Version: version(),
		// Without a validator, cobra would answer an unknown command itself.
		Args: cobra.ArbitraryArgs,
		RunE: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return usageError{}
			}
			return usageError{fmt.Sprintf("unknown command %q", args[0])}
		},
		SilenceErrors:     true,
		SilenceUsage:      true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		if !cmd.HasParent() {
			return usageError{err.Error()}
		}
		return usageError{strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name()+" ") + ": " + err.Error()}
	})
	g := root.PersistentFlags()
	c.global.store = g.String("store", "", "the store's directory")
	c.global.secrets = g.String("secrets", "", "a directory of keys and passwords to decrypt with")
	c.global.jobs = g.IntP("jobs", "j", 0, "objects to work on at once (default: one per CPU)")
	c.global.tune = g.String("tune", "", "NAME=VALUE,... machine-dependent parameters")
	c.global.cpuProfile = g.String("cpuprofile", "", "write a Go CPU profile to FILE")
	c.global.debugAddr = g.String("debug-addr", "", "serve pprof and expvar at [HOST:]PORT (host 127.0.0.1)")
	c.global.effort = g.String("effort", "full", "how far ingest and rescan decompose: full, expose or store")
	c.global.log = g.String("log", "", "append log records to FILE, as with -v, instead of stderr")
	c.global.logFormat = g.String("log-format", "text", "log records as text or json (JSON Lines)")
	c.global.search = g.Bool("search", false, "search for zip passwords once the lists fail")
	c.global.allowUnbuildable = g.Bool("allow-unbuildable", false, "open a store whose recipes name ops this build lacks (a warning, not an error)")
	c.global.readOnly = g.Bool("read-only", false, "open the store without writing to it; reads pin nothing, so a GC elsewhere can fail them")
	c.global.searchMaxLen = g.Int("search-maxlen", zipcrypto.DefaultSearch.MaxLen, "longest alphanumeric password searched")
	c.global.searchNumericMaxLen = g.Int("search-numeric-maxlen", zipcrypto.DefaultSearch.NumericMaxLen, "longest numeric password searched")
	root.AddCommand(c.initCmd(), c.ingest(), c.aliases(), c.lookup(), c.get(), c.export(), c.importCmd(), c.unbundle(), c.verify(), c.doctor(), c.rescan(),
		c.pack(), c.compact(), c.status(), c.stats(), c.gc(), c.trash(), c.restore(), c.purge(), c.sweep(), c.cache(), c.recipe(), c.views(), c.ref(), c.tree(), c.serve(), c.ops(), c.opBuild(), c.debug(), c.benchmark())
	root.AddCommand(c.mount()...)
	for _, fn := range c.extra {
		for _, cmd := range fn(&App{c}) {
			if slices.ContainsFunc(root.Commands(), func(o *cobra.Command) bool { return o.Name() == cmd.Name() }) {
				return root, fmt.Errorf("command %s is added twice", cmd.Name())
			}
			root.AddCommand(cmd)
		}
	}
	if args == nil {
		args = []string{} // nil is cobra's cue to read os.Args
	}
	root.SetArgs(args)
	return root.ExecuteContextC(ctx)
}

type command struct {
	ctx    context.Context
	reg    *reassemble.Registry
	name   string                        // WithName
	extra  []func(*App) []*cobra.Command // WithCommands
	global struct {
		store, secrets, tune, cpuProfile, debugAddr, effort, log, logFormat *string
		jobs, searchMaxLen, searchNumericMaxLen                             *int
		search, allowUnbuildable, readOnly                                  *bool
	}
	storeDir       string
	keylessAES     bool                // register the AES analyzer with no secrets: rescan --redo-drop
	jobs           int                 // -j; 0 is the archive's default
	tuned          []reassemble.Option // --tune
	effort         reassemble.Effort   // --effort
	logFile        *os.File            // --log, open
	logFormat      string              // --log-format
	stdout, stderr io.Writer
	st             *fsstore.Store        // opened by open, closed when the command ends
	archives       []*reassemble.Archive // opened on st
}

// run makes a command's RunE: fn runs after the global flags take effect.
func (c *command) run(fn func(args []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		stop, err := c.setup(cmd)
		if err != nil {
			return err
		}
		defer stop()
		defer c.closeStore()
		return fn(args)
	}
}

// setup applies the environment under the global flags, then what they ask for; stop ends
// what it started.
func (c *command) setup(cmd *cobra.Command) (stop func(), err error) {
	env := viper.New()
	env.SetEnvPrefix(strings.TrimSuffix(c.env(""), "_"))
	env.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	env.AutomaticEnv()
	cmd.Root().PersistentFlags().VisitAll(func(f *pflag.Flag) {
		// --tune merges with its variable rather than replacing it.
		if err != nil || f.Changed || f.Name == "tune" || !env.IsSet(f.Name) {
			return
		}
		if serr := f.Value.Set(env.GetString(f.Name)); serr != nil {
			err = usageError{fmt.Sprintf("$%s: %v", c.env(f.Name), serr)}
		}
	})
	if err != nil {
		return nil, err
	}
	limitHeap()
	g := c.global
	end := func() {}
	if *g.cpuProfile != "" {
		f, err := os.Create(*g.cpuProfile)
		if err != nil {
			return nil, err
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			f.Close()
			return nil, err
		}
		end = func() {
			pprof.StopCPUProfile()
			f.Close()
		}
	}
	if *g.debugAddr != "" {
		stopDebug, err := c.serveDebug(*g.debugAddr)
		if err != nil {
			end()
			return nil, err
		}
		endProfile := end
		end = func() {
			stopDebug()
			endProfile()
		}
	}
	defer func() {
		if err != nil {
			end()
		}
	}()
	reg := c.reg
	var passwords []string
	if *g.secrets != "" {
		secrets, err := aes.LoadSecrets(*g.secrets)
		if err != nil {
			return nil, fmt.Errorf("secrets: %w", err)
		}
		if passwords, err = zipcrypto.LoadPasswords(*g.secrets); err != nil {
			return nil, fmt.Errorf("secrets: %w", err)
		}
		if len(secrets) == 0 && len(passwords) == 0 {
			return nil, fmt.Errorf("secrets: no keys or password lists in %s", *g.secrets)
		}
		if len(secrets) > 0 {
			reg = reg.Clone()
			// A consumer's own is replaced by one with its keys too.
			for _, an := range reg.Analyzers() {
				if own, ok := an.(aes.Analyzer); ok {
					secrets = append(secrets, own.Secrets...)
				}
			}
			if err := setAnalyzer(reg, aes.New(reg, secrets)); err != nil {
				return nil, err
			}
		}
	}
	if c.keylessAES && *g.secrets == "" && !slices.ContainsFunc(reg.Analyzers(), func(a reassemble.Analyzer) bool { return a.ID() == aes.ID }) {
		// A recheck reads each recipe's own key: the analyzer needs no secrets.
		reg = reg.Clone()
		if err := reg.RegisterAnalyzer(aes.New(reg, nil), aesPriority); err != nil {
			return nil, err
		}
	}
	if len(passwords) > 0 || *g.search {
		var sr *zipcrypto.Search
		if *g.search {
			b := *zipcrypto.DefaultSearch
			b.MaxLen, b.NumericMaxLen = *g.searchMaxLen, *g.searchNumericMaxLen
			sr = &b
		}
		reg = reg.Clone()
		za := zipcrypto.New(reg, passwords)
		za.Search = sr
		if err := setAnalyzer(reg, za); err != nil {
			return nil, err
		}
		if len(passwords) > 0 {
			if err := setAnalyzer(reg, aerith.New(passwords)); err != nil {
				return nil, err
			}
		}
	}
	tuned, err := parseTune(env.GetString("tune"), *g.tune)
	if err != nil {
		return nil, usageError{err.Error()}
	}
	effort, err := reassemble.ParseEffort(*g.effort)
	if err != nil {
		return nil, usageError{"--effort: " + err.Error()}
	}
	c.reg, c.storeDir, c.jobs, c.tuned, c.effort, c.logFormat = reg, *g.store, *g.jobs, tuned, effort, *g.logFormat
	if c.logFormat != "text" && c.logFormat != "json" {
		return nil, usageError{fmt.Sprintf("--log-format %q: want text or json", c.logFormat)}
	}
	if *g.log != "" {
		f, err := os.OpenFile(*g.log, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
		if err != nil {
			return nil, err
		}
		c.logFile = f
		prev := end
		end = func() {
			f.Close()
			prev()
		}
	}
	return end, nil
}

// setAnalyzer puts a in place of reg's analyzer with its ID, or, if it has none, last.
func setAnalyzer(reg *reassemble.Registry, a reassemble.Analyzer) error {
	if reg.ReplaceAnalyzer(a) == nil {
		return nil
	}
	return reg.RegisterAnalyzer(a, aesPriority)
}

// addLogger adds the command's logger (logger) to opts.
func (c *command) addLogger(opts *[]reassemble.Option, verbose bool) error {
	l, err := c.logger(verbose)
	if err != nil {
		return err
	}
	*opts = append(*opts, reassemble.WithLogger(l))
	return nil
}

func (c *command) open(opts ...reassemble.Option) (*fsstore.Store, *reassemble.Archive, error) {
	if c.storeDir == "" {
		return nil, nil, usageError{"no store: pass --store DIR or set " + c.env("store")}
	}
	open := fsstore.Open
	if *c.global.readOnly {
		open = fsstore.OpenReadOnly
	}
	st, err := open(c.storeDir)
	if err != nil {
		return nil, nil, err
	}
	c.st = st
	opts = append([]reassemble.Option{reassemble.WithTool(c.name), reassemble.WithEffort(c.effort)}, opts...)
	if c.jobs > 0 {
		opts = append(opts, reassemble.WithConcurrency(c.jobs))
	}
	opts = append(opts, c.tuned...)
	a := reassemble.New(st, c.reg, opts...)
	// Found when the store opens, not when a read of one of its objects fails.
	if err := a.CheckOps(); err != nil {
		var u reassemble.UnbuildableOpsError
		if !errors.As(err, &u) {
			return nil, nil, err
		}
		if !*c.global.allowUnbuildable {
			return nil, nil, fmt.Errorf("%w; objects built only through them cannot be read (--allow-unbuildable opens it anyway)", err)
		}
		fmt.Fprintf(c.stderr, "%s: warning: %v\n", c.name, err)
	}
	debugArchive.Store(a)
	c.archives = append(c.archives, a)
	return st, a, nil
}

// closeStore closes the store a command opened. A command sets the refs it means to before
// it ends, so what its archives stored need not stay pinned for one to be set.
func (c *command) closeStore() {
	for _, a := range c.archives {
		if err := errors.Join(a.ReleasePins(), a.Close()); err != nil {
			fmt.Fprintf(c.stderr, "%s: %v\n", c.name, err)
		}
	}
	c.archives = nil
	if c.st != nil {
		c.st.Close()
		c.st = nil
	}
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

func (c *command) initCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "init [--hash blake3|sha256] [--aliases KINDS] [--optional-aliases KINDS]",
		Short: "create a store",
		Long: `Create a store naming objects by --hash (blake3; never changed), computing the alias
kinds --aliases lists, and those --optional-aliases lists when there is time (see aliases).`,
	}
	hash := cmd.Flags().String("hash", string(reassemble.DefaultHash), "the identity hash: blake3 or sha256")
	kinds := cmd.Flags().String("aliases", joinKinds(reassemble.DefaultAliasKinds()), "alias kinds to compute (see aliases)")
	optional := cmd.Flags().String("optional-aliases", joinKinds(reassemble.DefaultOptionalAliasKinds()), "alias kinds to compute when there is time")
	cmd.RunE = c.run(func(args []string) error { return c.init(args, *hash, *kinds, *optional) })
	return cmd
}

// joinKinds spells kinds as ParseAliasKinds reads them.
func joinKinds(kinds []reassemble.DigestKind) string {
	ss := make([]string, len(kinds))
	for i, k := range kinds {
		ss[i] = string(k)
	}
	return strings.Join(ss, ",")
}

func (c *command) init(args []string, hash, kinds, optional string) error {
	if len(args) != 0 {
		return usageError{"init takes no arguments"}
	}
	if c.storeDir == "" {
		return usageError{"no store: pass --store DIR or set " + c.env("store")}
	}
	h, err := reassemble.ParseHashAlgo(hash)
	if err != nil {
		return usageError{err.Error()}
	}
	ks, err := reassemble.ParseAliasKinds(kinds)
	if err != nil {
		return usageError{err.Error()}
	}
	opt, err := reassemble.ParseAliasKinds(optional)
	if err != nil {
		return usageError{err.Error()}
	}
	st, err := fsstore.InitWith(c.storeDir, fsstore.Settings{Hash: h, Aliases: ks, OptionalAliases: opt})
	if err != nil {
		return err
	}
	return st.Close()
}

func (c *command) ingest() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ingest (--ref NAME | --no-ref) [--keep-blobs] [--aliases] [--no-prove] [-v] FILE...",
		Short: "store and decompose files",
		Long: `Store and decompose files; prints each one's identity hash. Deltas between releases are
pack's. --aliases: also compute the aliases of what it stores as it
stores it, on cores ingest leaves idle, waiting for the store's alias kinds (none by default);
the aliases command computes them otherwise. Provisional recipes (--tune proof-hold) are
proven on the same idle cores, their kept bytes released before it returns; --no-prove
leaves them for compact, the aliases step, or a read.`,
	}
	f := cmd.Flags()
	ref := f.String("ref", "", "the ref to name the file by")
	noRef := f.Bool("no-ref", false, "store unreferenced")
	keep := f.Bool("keep-blobs", false, "keep decomposed objects' blobs too")
	aliases := f.Bool("aliases", false, "also compute aliases, on idle cores")
	noProve := f.Bool("no-prove", false, "leave provisional recipes unproven, their bytes kept")
	verbose := f.BoolP("verbose", "v", false, "log progress")
	cmd.RunE = c.run(func(args []string) error {
		c.tuned = append(c.tuned, reassemble.WithIngestProofs(!*noProve))
		if len(args) == 0 || (*ref != "" && len(args) != 1) {
			return usageError{"ingest takes files, and --ref only with one"}
		}
		// A ref is what gc keeps an object by, so ingesting without one must be deliberate.
		if (*ref != "") == *noRef {
			return usageError{"ingest needs --ref NAME, or --no-ref to store it unreferenced"}
		}
		return c.ingestFiles(args, *ref, *keep, *aliases, *verbose)
	})
	return cmd
}

func (c *command) ingestFiles(files []string, ref string, keep, aliases, verbose bool) error {
	opts := []reassemble.Option{reassemble.WithKeepBlobs(keep), reassemble.WithIngestAliases(aliases)}
	if err := c.addLogger(&opts, verbose); err != nil {
		return err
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
		if err == nil && aliases {
			var rep reassemble.AliasReport
			rep, err = a.AliasesFrom(c.ctx, []reassemble.Hash{p.d.ID}, map[reassemble.Hash]io.ReaderAt{p.d.ID: p.f})
			if verbose {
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
	for _, p := range files {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		start := time.Now()
		d, wait, err := a.IngestDeferred(c.ctx, f, reassemble.Hint{Path: filepath.Base(p)}) // a file as it is: read at offsets, not spooled
		if err == nil && ref != "" {
			err = st.SetRef(ref, d.ID)
		}
		if err != nil {
			wait()
			f.Close()
			return fmt.Errorf("%s: %w", p, err)
		}
		fmt.Fprintf(c.stdout, "%s  %s\n", d.ID, p)
		if verbose {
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
	if ref == "" {
		return nil
	}
	return c.syncTrees(st, a, tree.Refs)
}

func (c *command) aliases() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "aliases [--kinds KINDS] [--optional KINDS] [-v]",
		Short: "compute the alias kinds objects lack",
		Long: `Compute the alias kinds objects lack, optional ones included, -j objects at once, each
read once (none for objects decomposing made up, such as a database's decompressed pages).
Ingest waits only for the store's kinds; it hashes the optional ones while its own work
runs, and gives them up when it ends, for this to finish. Last, it builds each provisional
recipe (one ingest stored unproven, keeping its object's bytes: --tune proof-hold) and
compares it with its object: proven, the bytes kept for it are released; disproven, the
recipe is dropped and the bytes stay.

--kinds and --optional first set the store's kinds: a comma list, "all" or "none", of sha256
sha1 md5 sha512 git-sha1 git-sha256 s3-8m s3-16m dropbox crc32 adler32 xxh64 xxh32 crc64
crc32-bzip2. A kind in both is not optional.`,
	}
	kinds := cmd.Flags().String("kinds", "", "first set the store's alias kinds")
	optional := cmd.Flags().String("optional", "", "first set the store's optional alias kinds")
	verbose := cmd.Flags().BoolP("verbose", "v", false, "log progress")
	cmd.RunE = c.run(func(args []string) error { return c.computeAliases(args, *kinds, *optional, *verbose) })
	return cmd
}

func (c *command) computeAliases(args []string, kinds, optional string, verbose bool) error {
	if len(args) != 0 {
		return usageError{"aliases takes no arguments"}
	}
	var opts []reassemble.Option
	if err := c.addLogger(&opts, verbose); err != nil {
		return err
	}
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	if kinds != "" {
		ks, err := reassemble.ParseAliasKinds(kinds)
		if err != nil {
			return usageError{err.Error()}
		}
		if err := st.SetAliasKinds(ks); err != nil {
			return err
		}
	}
	if optional != "" {
		ks, err := reassemble.ParseAliasKinds(optional)
		if err != nil {
			return usageError{err.Error()}
		}
		if err := st.SetOptionalAliasKinds(ks); err != nil {
			return err
		}
	}
	rep, err := a.Aliases(c.ctx)
	fmt.Fprintf(c.stdout, "%d objects read (%d bytes), %d aliases added, %d failed, %d provisional recipes proven, %d disproven, %s\n",
		rep.Objects, rep.Bytes, rep.Added, rep.Failed, rep.Proofs.Proven, rep.Proofs.Disproven, rep.Elapsed.Round(time.Millisecond))
	return err
}

func (c *command) lookup() *cobra.Command {
	return &cobra.Command{
		Use:   "lookup DIGEST...",
		Short: "list every object with a digest: identity hash and size",
		RunE:  c.run(c.lookupDigests),
	}
}

func (c *command) lookupDigests(args []string) error {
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

func (c *command) get() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "get [-o OUT] OBJECT",
		Short: "rebuild an object, verified; stdout by default",
	}
	out := cmd.Flags().StringP("out", "o", "", "write to OUT, once verified")
	cmd.RunE = c.run(func(args []string) error { return c.build(args, *out) })
	return cmd
}

func (c *command) build(args []string, out string) error {
	if len(args) != 1 {
		return usageError{"get takes one object"}
	}
	var opts []reassemble.Option
	if err := c.addLogger(&opts, false); err != nil { // records only to --log
		return err
	}
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	h, err := c.resolve(st, args[0])
	if err != nil {
		return err
	}
	if out == "" {
		w := bufio.NewWriterSize(c.stdout, 1<<20)
		if err := a.Build(c.ctx, h, w); err != nil {
			return err
		}
		return w.Flush()
	}
	// Build into a temporary file and rename, so OUT never holds unverified bytes.
	f, err := os.CreateTemp(filepath.Dir(out), ".reassemble-*")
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
	return os.Rename(f.Name(), out)
}

func (c *command) verify() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify [--all] [--aliases] [OBJECT...]",
		Short: "rebuild and check the identity hash and size",
		Long:  "Rebuild and check the identity hash and size; --aliases: the aliases recorded too;\n--all: every ref.",
	}
	all := cmd.Flags().Bool("all", false, "every ref")
	aliases := cmd.Flags().Bool("aliases", false, "check the aliases recorded too")
	cmd.RunE = c.run(func(args []string) error { return c.verifyObjects(args, *all, *aliases) })
	return cmd
}

func (c *command) verifyObjects(args []string, all, aliases bool) error {
	if all == (len(args) > 0) {
		return usageError{"verify takes objects, or --all"}
	}
	var opts []reassemble.Option
	if err := c.addLogger(&opts, false); err != nil { // records only to --log
		return err
	}
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	targets := map[string]reassemble.Hash{}
	if all {
		if targets, err = st.Refs(); err != nil {
			return err
		}
	} else {
		for _, arg := range args {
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
	names := map[reassemble.Hash][]string{}
	var hs []reassemble.Hash
	for name, h := range targets {
		if names[h] == nil {
			hs = append(hs, h)
		}
		names[h] = append(names[h], name)
	}
	failed, n := 0, 0
	// Each ref's line as its object is done: a long verify shows how far it has got.
	err = a.VerifyAll(c.ctx, hs, aliases, jobs, func(h reassemble.Hash, err error) {
		slices.Sort(names[h])
		for _, name := range names[h] {
			n++
			if err != nil {
				failed++
				fmt.Fprintf(c.stdout, "FAIL  %s  %s: %v\n", h, name, err)
				continue
			}
			fmt.Fprintf(c.stdout, "ok    %s  %s\n", h, name)
		}
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stdout, "%d of %d refs ok\n", n-failed, len(targets))
	if failed > 0 {
		return fmt.Errorf("%d of %d failed", failed, len(targets))
	}
	return nil
}

func (c *command) doctor() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "find objects with no way left to be built",
		Long: `Find objects with no way left to be built from what is stored, and the refs that reach one,
from the index, and whether blobs' files are there and of the size recorded: nothing is read
or built, so bytes changed in place are verify's to find, and move to trash. Restore brings
one back that was deleted, or whose file is in trash (restore --missing); else ingest a file
that holds it again.`,
		RunE: c.run(c.findUnbuildable),
	}
}

func (c *command) findUnbuildable(args []string) error {
	if len(args) != 0 {
		return usageError{"doctor takes no arguments"}
	}
	_, a, err := c.open()
	if err != nil {
		return err
	}
	rep, err := a.Unbuildable(c.ctx)
	if err != nil {
		return err
	}
	for _, o := range rep.Objects {
		fmt.Fprintf(c.stdout, "object  %s  %d\n", o.ID, o.Size)
	}
	for _, r := range rep.Refs {
		how := "does not build"
		if r.Builds {
			how = "builds, but holds one that does not"
		}
		fmt.Fprintf(c.stdout, "ref     %s  %s  %s\n", r.ID, r.Name, how)
	}
	fmt.Fprintf(c.stdout, "%d objects cannot be built, %d refs reach one\n", len(rep.Objects), len(rep.Refs))
	if n := len(rep.Objects) + len(rep.Refs); n > 0 {
		return errors.New("the store is damaged")
	}
	return nil
}

func (c *command) pack() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pack [-v] [--mem SIZE]",
		Short: "store blobs as deltas of other releases' files",
		Long: `Store blobs as deltas of other releases' files, -j at once; a blob is searched again only
once its bases change. --mem bounds the memory diffs hold at once (default 4G): more runs
more large pairs side by side. -v logs each pair and, every 5s, progress with an
estimated end.`,
	}
	verbose := cmd.Flags().BoolP("verbose", "v", false, "log each pair, and progress")
	mem := cmd.Flags().String("mem", "", "memory diffs hold at once (default 4G)")
	cmd.RunE = c.run(func(args []string) error { return c.packBlobs(args, *mem, *verbose) })
	return cmd
}

func (c *command) packBlobs(args []string, mem string, verbose bool) error {
	if len(args) != 0 {
		return usageError{"pack takes no arguments"}
	}
	opts, err := packMemory("pack", mem)
	if err != nil {
		return err
	}
	if err := c.addLogger(&opts, verbose); err != nil {
		return err
	}
	defer packHeap()()
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	rep, err := a.Pack(c.ctx)
	c.packed(rep)
	if err != nil {
		return err
	}
	return c.syncTrees(st, a, tree.Storage)
}

func packMemory(cmd, mem string) ([]reassemble.Option, error) {
	if mem == "" {
		return nil, nil
	}
	n, err := parseSize(mem)
	if err != nil {
		return nil, usageError{cmd + " --mem: " + err.Error()}
	}
	return []reassemble.Option{reassemble.WithDeltaMemory(n)}, nil
}

// packHeap has the heap collected often until what it returns is called. Pack's is mostly large
// buffers without pointers, cheap to collect: at the default GOGC it grew to twice the delta
// memory budget (7.5 GB against 4 GiB, live under 4), at 10 to as much as the budget, in the
// same time.
func packHeap() func() {
	if os.Getenv("GOGC") != "" {
		return func() {}
	}
	was := debug.SetGCPercent(10)
	return func() { debug.SetGCPercent(was) }
}

func (c *command) packed(rep reassemble.PackReport) {
	fmt.Fprintf(c.stdout, "%d blobs tried, %d already tried against the same bases, %d with no base yet, %d stored as deltas, %d bytes moved to trash for %d bytes of deltas, %d whole deltas rechunked, %s\n",
		rep.Tried, rep.Skipped, rep.Alone, rep.Deltas, rep.Trashed, rep.Added, rep.Rechunked, rep.Elapsed.Round(time.Millisecond))
	fmt.Fprintf(c.stdout, "cascade: %d sized out, %d screened out (%d candidates dropped), %d anchored out, %d probed out, %d encoded; at most %d MB budgeted at once\n",
		rep.Sized, rep.Screened, rep.Dropped, rep.Anchored, rep.Probed, rep.Encoded, rep.MemoryPeak>>20)
}

func (c *command) rescan() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rescan [--redo ANALYZER [--redo-op OP [--redo-min-size SIZE] [--redo-min-side PERCENT]] [--redo-opaque] [--redo-drop [--redo-head-only]] [--dry-run]] [--aliases] [-v]",
		Short: "decompose stored blobs with the current analyzers",
		Long: `Decompose stored blobs with the current analyzers, including those pack made deltas,
which are built to be analyzed: the new recipe sits beside the delta. --aliases as ingest's.
Containers whose analyzer now lists more of their files (empty ones, hard links) are listed
again first, from their recipes alone. Files stored cut into numbered parts (x.db, x.001,
x.002, or x.001, x.002), in one container or several, are joined last, if the joined file says
it is of just that length and decomposes; the parts are then kept as ranges of it.
So are the parts of a split sparse image (x_sparsechunk.0, x_sparsechunk.1) in one container.
--redo ANALYZER instead offers everything that analyzer (aes, or aes@1) decomposed to it again,
replacing its recipes with what it proposes now: what a newer form of its recipe adds, such
as an index for range reads, reaches what was stored before. --redo-op OP narrows it to the
recipes using OP, of objects of --redo-min-size and up, and moves them to whatever else the
analyzer proposes now, keeping those it proposes nothing else for: --redo deflate --redo-op
preflate@1 --redo-min-size 64M moves streams rankflate takes now off preflate.
--redo-min-side PERCENT instead offers those of OP's recipes whose inputs past the first are at
least that share of the object, OP allowed, and replaces a recipe only with a smaller one:
--redo deflate --redo-op rankflate@1 --redo-min-side 1 reaches streams whose encoder rankflate
had no close model of.
--redo-opaque narrows it to recipes whose members are all blobs no analyzer read: what a
false proposal leaves. --redo-drop rechecks those recipes instead of redoing them, from
their own params and inputs (no secrets needed): an object with one its analyzer would not
propose now is kept as a blob, built and checked, and that recipe removed. --dry-run counts
what a redo would offer; with --redo-drop it rechecks and lists what would be undone.
--redo-head-only rechecks only as far as heads settle, and counts the objects only a full
read could. --redo-better narrows it to recipes the analyzer has a better reading for now, by
the heads of their inputs alone: --redo aes --redo-better, with --secrets, replaces an IV that
was a guess once another shows itself right. With --dry-run it lists those, and the guesses
nothing better is known for.`,
	}
	aliases := cmd.Flags().Bool("aliases", false, "also compute aliases, on idle cores")
	verbose := cmd.Flags().BoolP("verbose", "v", false, "log progress")
	redo := cmd.Flags().String("redo", "", "re-propose what this analyzer decomposed, replacing its recipes")
	redoOp := cmd.Flags().String("redo-op", "", "with --redo, only the recipes using this op (name@version), moved to another")
	redoMin := cmd.Flags().String("redo-min-size", "0", "with --redo-op, only objects this size and up")
	redoSide := cmd.Flags().Float64("redo-min-side", 0, "with --redo-op, only recipes needing this % of the object beside their first input, for smaller ones")
	dryRun := cmd.Flags().Bool("dry-run", false, "with --redo, count what would be offered")
	redoOpaque := cmd.Flags().Bool("redo-opaque", false, "with --redo, only recipes whose members no analyzer read")
	redoDrop := cmd.Flags().Bool("redo-drop", false, "with --redo, recheck recipes and undo those their analyzer refuses now")
	headOnly := cmd.Flags().Bool("redo-head-only", false, "with --redo-drop, recheck only what heads settle and count the rest")
	better := cmd.Flags().Bool("redo-better", false, "with --redo, only recipes the analyzer has a better reading for now")
	run := c.run(func(args []string) error {
		var o reassemble.RedoOptions
		minSize, err := sizeOrZero(*redoMin)
		switch {
		case err != nil:
			return usageError{"--redo-min-size: " + err.Error()}
		case *redo == "" && (*redoOp != "" || *dryRun || minSize > 0 || *redoSide != 0 || *redoOpaque || *redoDrop || *better):
			return usageError{"--redo-op, --redo-min-size, --redo-min-side, --redo-opaque, --redo-drop, --redo-better and --dry-run go with --redo"}
		case *better && (*redoDrop || *redoOp != ""):
			return usageError{"--redo-better does not go with --redo-drop or --redo-op"}
		case *headOnly && !*redoDrop:
			return usageError{"--redo-head-only goes with --redo-drop"}
		case *redoOp == "" && minSize > 0:
			return usageError{"--redo-min-size goes with --redo-op"}
		case *redoOp == "" && *redoSide != 0:
			return usageError{"--redo-min-side goes with --redo-op"}
		case !(*redoSide >= 0 && *redoSide <= 100):
			return usageError{"--redo-min-side: want a percentage"}
		case *redoOp != "":
			if _, err := reassemble.ParseOpID(*redoOp); err != nil {
				return usageError{"--redo-op: " + err.Error()}
			}
			if o = reassemble.RedoOp(*redoOp, minSize); *redoSide > 0 {
				o = reassemble.RedoSide(*redoOp, minSize, *redoSide/100)
			}
		}
		o.DryRun, o.Opaque, o.Drop, o.HeadOnly, o.Better = *dryRun, *redoOpaque, *redoDrop, *headOnly, *better
		return c.rescanBlobs(args, *redo, o, *aliases, *verbose)
	})
	// Before setup, which builds the registry.
	cmd.RunE = func(cc *cobra.Command, args []string) error {
		c.keylessAES = *redoDrop
		return run(cc, args)
	}
	return cmd
}

func (c *command) rescanBlobs(args []string, redo string, o reassemble.RedoOptions, aliases, verbose bool) error {
	if len(args) != 0 {
		return usageError{"rescan takes no arguments"}
	}
	opts := []reassemble.Option{reassemble.WithIngestAliases(aliases)}
	if err := c.addLogger(&opts, verbose); err != nil {
		return err
	}
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	start := time.Now()
	if redo != "" {
		rep, err := a.RedoWith(c.ctx, redo, o)
		c.passedOver(rep)
		if o.Drop {
			if err != nil {
				return err
			}
			verb := "undone"
			if o.DryRun {
				verb = "would be undone"
			}
			for _, h := range rep.Undone {
				fmt.Fprintln(c.stdout, h)
			}
			fmt.Fprintf(c.stdout, "%d recipes of %d objects rechecked, %d objects %s (kept as blobs), %s\n", rep.Tried, rep.Selected, rep.Dropped, verb, time.Since(start).Round(time.Millisecond))
			if o.HeadOnly {
				fmt.Fprintf(c.stdout, "%d objects need a full read to settle\n", rep.Unsettled)
			}
			return nil
		}
		if o.DryRun {
			for _, h := range rep.Better {
				fmt.Fprintln(c.stdout, h, "better")
			}
			for _, h := range rep.Guessed {
				fmt.Fprintln(c.stdout, h, "guess")
			}
			fmt.Fprintf(c.stdout, "%d objects, %d bytes, would be redone\n", rep.Selected, rep.SelectedBytes)
			return err
		}
		fmt.Fprintf(c.stdout, "%d objects redone, %d recipes replaced, %d kept, %s\n", rep.Tried, rep.Revised, rep.Tried-rep.Revised, time.Since(start).Round(time.Millisecond))
		if err != nil {
			return err
		}
		return c.syncTrees(st, a, tree.Full)
	}
	rep, err := a.Rescan(c.ctx)
	c.rescanned(rep, time.Since(start))
	if err != nil {
		return err
	}
	return c.syncTrees(st, a, tree.Full)
}

func (c *command) rescanned(rep reassemble.RescanReport, took time.Duration) {
	c.passedOver(rep)
	if rep.Relisted > 0 {
		fmt.Fprintf(c.stdout, "%d containers' files listed again\n", rep.Relisted)
	}
	if rep.Joined > 0 {
		fmt.Fprintf(c.stdout, "%d files joined from their parts or members\n", rep.Joined)
	}
	fmt.Fprintf(c.stdout, "%d blobs tried, %d decomposed, %d already tried, %d revised, %d bytes moved to trash, %s\n",
		rep.Tried, rep.Decomposed, rep.Skipped, rep.Revised, rep.Trashed, took.Round(time.Millisecond))
}

// passedOver says which objects a rescan left because they do not build.
func (c *command) passedOver(rep reassemble.RescanReport) {
	for _, h := range rep.Unbuildable {
		fmt.Fprintf(c.stdout, "%s does not build: passed over (see doctor)\n", h)
	}
}

func (c *command) compact() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "compact [--aliases] [-v] [--mem SIZE]",
		Short: "do what a lesser --effort deferred, prove provisional recipes, then pack",
		Long: `Rescan stored blobs at full effort, which decomposes what ingest at --effort expose or store
left whole (a ZIPVFS map database into its pages and rows), then prove the provisional
recipes ingest left (releasing the bytes kept for them), then pack: what saves space, done
when time allows. Proving and packing are skipped if nothing changed since they last finished.
Flags as rescan's and pack's.`,
	}
	aliases := cmd.Flags().Bool("aliases", false, "also compute aliases, on idle cores")
	verbose := cmd.Flags().BoolP("verbose", "v", false, "log progress")
	mem := cmd.Flags().String("mem", "", "memory pack's diffs hold at once (default 4G)")
	cmd.RunE = c.run(func(args []string) error {
		if len(args) != 0 {
			return usageError{"compact takes no arguments"}
		}
		c.effort = reassemble.EffortFull
		return c.compactStore(*aliases, *verbose, *mem)
	})
	return cmd
}

func (c *command) compactStore(aliases, verbose bool, mem string) error {
	opts, err := packMemory("compact", mem)
	if err != nil {
		return err
	}
	opts = append(opts, reassemble.WithIngestAliases(aliases))
	if err := c.addLogger(&opts, verbose); err != nil {
		return err
	}
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	start := time.Now()
	said := "" // the last step reported
	// report prints what each step did as the next starts, and once more at the end.
	report := func(rep reassemble.CompactReport) {
		if rep.Rescan != nil && said == "" {
			said = "rescan"
			c.rescanned(*rep.Rescan, time.Since(start))
		}
		if rep.Prove != nil && said == "rescan" {
			said = "prove"
			c.proven(*rep.Prove)
		}
		if rep.Pack != nil {
			c.packed(*rep.Pack)
		}
	}
	restore := func() {}
	defer func() { restore() }()
	synced := false
	sync := func() error { // rescan's files, before what may take long
		if synced {
			return nil
		}
		synced = true
		return c.syncTrees(st, a, tree.Full)
	}
	rep, err := a.Compact(c.ctx, reassemble.CompactOptions{Step: func(step string, done reassemble.CompactReport) error {
		report(done)
		if step == "rescan" {
			return nil
		}
		if step == "pack" {
			restore = packHeap()
		}
		return sync()
	}})
	report(rep)
	if err != nil {
		return err
	}
	if rep.Prove == nil && rep.Pack == nil {
		fmt.Fprintln(c.stdout, "nothing to prove or pack since the last compact")
	}
	if err := sync(); err != nil || rep.Pack == nil {
		return err
	}
	return c.syncTrees(st, a, tree.Storage)
}

func (c *command) proven(rep reassemble.ProveReport) {
	fmt.Fprintf(c.stdout, "%d provisional recipes proven (%d bytes released, %d moved to trash), %d disproven, %s\n", rep.Proven, rep.Released, rep.Trashed, rep.Disproven, rep.Elapsed.Round(time.Millisecond))
}

func (c *command) gc() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gc [--prune-recipes] [--prune-superseded] [--older-than DURATION] [--dry-run] [-v]",
		Short: "move objects no ref reaches to trash",
		Long:  "Move objects no ref reaches to trash, and what only they use; --prune-recipes first drops recipes a cheaper one makes\nredundant; --prune-superseded those of an older analyzer version, where a newer one's is\nproven, and with them files only the older found, and pack's deltas of what an analyzer has\nsince decomposed: what rescan left beside the new recipe.\nWhat a ref named until it was moved or deleted stays for the store's retention, or with --older-than for so long,\nthis once: 0s is not at all. In trash, restore brings it back until it is purged.",
	}
	prune := cmd.Flags().Bool("prune-recipes", false, "first drop recipes a cheaper one makes redundant")
	old := cmd.Flags().Bool("prune-superseded", false, "first drop recipes a newer version of their analyzer has replaced, and deltas of what is now decomposed")
	cmd.Flags().String("older-than", "", "keep what refs named only if they were moved or deleted less than so long ago, such as 24h, not the retention")
	dry := cmd.Flags().Bool("dry-run", false, "move nothing, report what would be")
	verbose := cmd.Flags().BoolP("verbose", "v", false, "log progress")
	cmd.RunE = c.run(func(args []string) error {
		older, err := olderThan(cmd)
		if err != nil {
			return err
		}
		return c.collect(args, reassemble.GCOptions{PruneRecipes: *prune, PruneSuperseded: *old, Older: older, DryRun: *dry}, *verbose)
	})
	return cmd
}

func (c *command) collect(args []string, gco reassemble.GCOptions, verbose bool) error {
	if len(args) != 0 {
		return usageError{"gc takes no arguments"}
	}
	var opts []reassemble.Option
	if err := c.addLogger(&opts, verbose); err != nil {
		return err
	}
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	start := time.Now()
	rep, err := a.GC(c.ctx, gco)
	verb := "moved to trash"
	if gco.DryRun {
		verb = "would be moved to trash"
	}
	if gco.PruneSuperseded {
		fmt.Fprintf(c.stdout, "%d superseded recipes %s\n", rep.Superseded, verb)
	}
	if gco.PruneRecipes {
		fmt.Fprintf(c.stdout, "%d dominated recipes of %d objects %s\n", rep.Pruned, rep.Thinned, verb)
	}
	fmt.Fprintf(c.stdout, "%d unreferenced objects (%d recipes, %d blob bytes) %s, %s\n",
		rep.Swept, rep.SweptRecipes, rep.Trashed, verb, time.Since(start).Round(time.Millisecond))
	if err != nil || gco.DryRun {
		return err
	}
	return c.syncTrees(st, a, tree.Storage)
}

func (c *command) views() *cobra.Command {
	return &cobra.Command{
		Use:   "views OBJECT",
		Short: "list what analyzers decoded from an object without a way back",
		Long:  "List what analyzers decoded from an object without a way back: identity hash, size,\nname and analyzer of each view.",
		RunE:  c.run(c.listViews),
	}
}

func (c *command) listViews(args []string) error {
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

func (c *command) recipe() *cobra.Command {
	return &cobra.Command{
		Use:   "recipe OBJECT",
		Short: "print the recipes for an object",
		RunE:  c.run(c.printRecipes),
	}
}

func (c *command) printRecipes(args []string) error {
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

func (c *command) ref() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ref [NAME [OBJECT]] | --delete NAME | --history",
		Short: "list refs, show one, set one, or delete one",
		Long: `List refs, show one, set one, or delete one. --history lists each ref moved to another object or
deleted, oldest first: when, the name, the object it named, and the one it was moved to. gc
keeps what it named for the store's retention; those it no longer does are marked expired.`,
	}
	del := cmd.Flags().Bool("delete", false, "delete NAME")
	history := cmd.Flags().Bool("history", false, "list what refs named before they were moved or deleted")
	cmd.RunE = c.run(func(args []string) error {
		switch {
		case *del && *history:
			return usageError{"ref takes --delete or --history, not both"}
		case *del:
			return c.deleteRef(args)
		case *history:
			return c.refHistory(args)
		}
		return c.refs(args)
	})
	return cmd
}

func (c *command) deleteRef(args []string) error {
	if len(args) != 1 {
		return usageError{"ref --delete takes one name"}
	}
	st, a, err := c.open()
	if err != nil {
		return err
	}
	if err := st.DeleteRef(args[0]); err != nil {
		return err
	}
	return c.syncTrees(st, a, tree.Refs)
}

func (c *command) refHistory(args []string) error {
	if len(args) != 0 {
		return usageError{"ref --history takes no arguments"}
	}
	st, _, err := c.open()
	if err != nil {
		return err
	}
	cs, err := st.RefLog()
	if err != nil {
		return err
	}
	for _, r := range cs {
		to, note := "deleted", ""
		if r.New != nil {
			to = "-> " + r.New.String()
		}
		if !r.Kept {
			note = "  (expired)"
		}
		fmt.Fprintf(c.stdout, "%s  %s  %s %s%s\n", r.At.UTC().Format(time.RFC3339), r.Name, r.Old, to, note)
	}
	return nil
}

func (c *command) refs(args []string) error {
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

func (c *command) ops() *cobra.Command {
	return &cobra.Command{
		Use:   "ops",
		Short: "list registered ops and analyzers",
		RunE:  c.run(c.listOps),
	}
}

func (c *command) listOps(args []string) error {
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

func (c *command) opBuild() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "op-build --op NAME@V [--params JSON] --size N [--range OFF,N] [-o FILE] [INPUT...]",
		Short: "run one op on input files, outside any store",
		Long: `Write the output of op NAME@V, N bytes in all (--range: N bytes from OFF of it), built from
--params and the INPUT files in order, to stdout or -o FILE. No store is opened and nothing
is checked: a later build that lacks the op runs this one to build its recipes, and checks
the objects built. Its flags and output stay as they are from release on.`,
	}
	f := cmd.Flags()
	id := f.String("op", "", "the op, as NAME@VERSION")
	params := f.String("params", "{}", "the recipe's params, as JSON")
	size := f.Int64("size", -1, "the op's whole output, in bytes")
	rng := f.String("range", "", "OFF,N: write only these bytes of the output")
	out := f.StringP("output", "o", "", "write to FILE, not stdout")
	temp := f.String("temp", "", "directory for the op's temporary files (default: the system's)")
	cmd.RunE = c.run(func(args []string) error {
		op, err := reassemble.ParseOpID(*id)
		if err != nil {
			return usageError{"op-build --op: " + err.Error()}
		}
		if *size < 0 {
			return usageError{"op-build needs --size"}
		}
		if !json.Valid([]byte(*params)) {
			return usageError{"op-build --params: not JSON"}
		}
		off, n := int64(0), *size
		if *rng != "" {
			if _, err := fmt.Sscanf(*rng, "%d,%d", &off, &n); err != nil {
				return usageError{"op-build --range: want OFF,N"}
			}
		}
		inputs := make([]reassemble.Input, len(args))
		for i, p := range args {
			fh, err := os.Open(p)
			if err != nil {
				return err
			}
			defer fh.Close()
			fi, err := fh.Stat()
			if err != nil {
				return err
			}
			if !fi.Mode().IsRegular() {
				return fmt.Errorf("op-build: %s: not a regular file (inputs are read at offsets)", p)
			}
			inputs[i] = reassemble.FileInput(fh, fi.Size())
		}
		w := c.stdout
		var fo *os.File
		if *out != "" {
			if fo, err = os.Create(*out); err != nil {
				return err
			}
			defer fo.Close()
			w = fo
		}
		bw := bufio.NewWriterSize(w, 1<<20)
		if err := reassemble.RunOp(c.ctx, c.reg, op, json.RawMessage(*params), inputs, *size, off, n, *temp, bw); err != nil {
			return err
		}
		if err := bw.Flush(); err != nil || fo == nil {
			return err
		}
		return fo.Close()
	})
	return cmd
}

func (c *command) debug() *cobra.Command {
	return &cobra.Command{
		Use:   "debug blockmap (map IMAGE FILESDIR OUT.json | build MAP.json FILESDIR OUT)",
		Short: "experiment with block maps on files outside a store",
		RunE:  c.run(c.debugBlockmap),
	}
}

func (c *command) debugBlockmap(args []string) error {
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
