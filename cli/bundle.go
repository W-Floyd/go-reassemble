package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"syscall"

	"github.com/spf13/cobra"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/tree"
)

func (c *command) export() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "export [-o BUNDLE] [--have OBJECT]... [--keys] OBJECT...",
		Short: "bundle what builds objects, for unbundle or another store",
		Long: `Write a bundle, one file holding the recipes that build each OBJECT and each blob those
need, once: what the objects share is sent once. unbundle rebuilds them from it with no
store, and import adds them to one. Stdout by default. An OBJECT named by a ref keeps that
name; one named by a digest is named by its hash.

--have OBJECT is one the receiver has the bytes of (the last release), and names to unbundle
or already has in its store: what the bundle needs of it is not sent. Run pack first, so that
files changed since are sent as deltas.

A delta's base is sent with it, though it be another file's content. Recipes that hold a
decryption key or password are left out, and what they build sent still encrypted, which is
usually larger; --keys sends them.`,
	}
	out := cmd.Flags().StringP("out", "o", "", "write to BUNDLE, once complete")
	have := cmd.Flags().StringArray("have", nil, "an object the receiver has (repeatable)")
	keys := cmd.Flags().Bool("keys", false, "let recipes holding keys and passwords into the bundle")
	verbose := cmd.Flags().BoolP("verbose", "v", false, "log to stderr")
	cmd.RunE = c.run(func(args []string) error { return c.exportObjects(args, *out, *have, *keys, *verbose) })
	return cmd
}

func (c *command) exportObjects(args []string, out string, have []string, keys, verbose bool) error {
	if len(args) == 0 {
		return usageError{"export takes one or more objects"}
	}
	defer c.interruptible()()
	var opts []reassemble.Option
	if err := c.addLogger(&opts, verbose); err != nil {
		return err
	}
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	items := func(args []string) ([]reassemble.BundleItem, error) {
		var its []reassemble.BundleItem
		for _, arg := range args {
			h, err := c.resolve(st, arg)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", arg, err)
			}
			if _, err := reassemble.ParseDigest(arg); err == nil {
				arg = h.String()
			}
			its = append(its, reassemble.BundleItem{Name: arg, ID: h})
		}
		return its, nil
	}
	targets, err := items(args)
	if err != nil {
		return err
	}
	o := reassemble.ExportOptions{Keys: keys}
	if o.Have, err = items(have); err != nil {
		return err
	}
	var rep reassemble.ExportReport
	n := &counter{}
	write := func(w io.Writer) (err error) {
		n.w = w
		rep, err = a.Export(c.ctx, n, targets, o)
		return err
	}
	if out == "" {
		err = write(c.stdout)
	} else {
		err = writeFile(out, write)
	}
	if err != nil {
		return err
	}
	var size int64
	for _, t := range rep.Targets {
		size += t.Size
	}
	fmt.Fprintf(c.stderr, "%d objects (%d bytes) in a %d-byte bundle: %d recipes, %d blobs (%d bytes)", len(rep.Targets), size, n.n, rep.Recipes, rep.Blobs, rep.Bytes)
	if rep.Whole > 0 {
		fmt.Fprintf(c.stderr, ", %d deltas sent whole", rep.Whole)
	}
	if rep.Deltas > 0 {
		fmt.Fprintf(c.stderr, ", %d deltas made", rep.Deltas)
	}
	fmt.Fprintln(c.stderr)
	if rep.Locked > 0 {
		fmt.Fprintf(c.stderr, "%d of them (%d bytes) sent encrypted, as only --keys would send what they hold\n", rep.Locked, rep.LockedBytes)
	}
	return nil
}

// counter counts what is written to w.
type counter struct {
	w io.Writer
	n int64
}

func (c *counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// writeFile writes out by way of a temporary file beside it, so that it is never partial.
func writeFile(out string, write func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(out), ".reassemble-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	w := bufio.NewWriterSize(f, 1<<20)
	err = write(w)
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

// interruptible has an interrupt end the command's work, so that it removes its scratch
// files, until stop; a second one kills it.
func (c *command) interruptible() (stop func()) {
	ctx, stop := signal.NotifyContext(c.ctx, os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	c.ctx = ctx
	return stop
}

// openBundle opens the bundle name, or standard input for "-".
func openBundle(name string) (*reassemble.Bundle, func(), error) {
	f := os.Stdin
	if name != "-" {
		var err error
		if f, err = os.Open(name); err != nil {
			return nil, nil, err
		}
	}
	b, err := reassemble.OpenBundle(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("%s: %w", name, err)
	}
	return b, func() { b.Close(); f.Close() }, nil
}

func (c *command) importCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import [--prefix DIR] [--no-ref] BUNDLE",
		Short: "add a bundle's objects to the store",
		Long: `Add the objects of BUNDLE (- for standard input; see export) to the store, each recipe
once it has built its object, and set the refs they were exported by, under --prefix. A ref
that names another object is an error, before anything is added.`,
	}
	prefix := cmd.Flags().String("prefix", "", "set refs under DIR")
	noRef := cmd.Flags().Bool("no-ref", false, "set none: gc will remove what no ref reaches")
	verbose := cmd.Flags().BoolP("verbose", "v", false, "log to stderr")
	cmd.RunE = c.run(func(args []string) error { return c.importBundle(args, *prefix, *noRef, *verbose) })
	return cmd
}

func (c *command) importBundle(args []string, prefix string, noRef, verbose bool) error {
	if len(args) != 1 {
		return usageError{"import takes one bundle"}
	}
	var opts []reassemble.Option
	if err := c.addLogger(&opts, verbose); err != nil {
		return err
	}
	st, a, err := c.open(opts...)
	if err != nil {
		return err
	}
	b, done, err := openBundle(args[0])
	if err != nil {
		return err
	}
	defer done()
	refs := map[string]reassemble.Hash{}
	if !noRef {
		for _, t := range b.Targets {
			name := path.Join(prefix, t.Name)
			if err := reassemble.ValidRefName(name); err != nil {
				return err
			}
			switch h, err := st.Ref(name); {
			case err == nil && h != t.ID:
				return fmt.Errorf("ref %s is already %s, not the bundle's %s: pass --prefix or --no-ref", name, h, t.ID)
			case err != nil && !errors.Is(err, reassemble.ErrNotFound):
				return err
			}
			refs[name] = t.ID
		}
	}
	rep, err := a.Import(c.ctx, b, false)
	if err != nil {
		return err
	}
	for name, h := range refs {
		if err := st.SetRef(name, h); err != nil {
			return err
		}
	}
	for _, t := range b.Targets {
		fmt.Fprintf(c.stdout, "%s  %s\n", t.ID, t.Name)
	}
	fmt.Fprintf(c.stderr, "%d recipes and %d blobs (%d bytes) added\n", rep.Recipes, rep.Blobs, rep.Bytes)
	if noRef {
		return nil
	}
	return c.syncTrees(st, a, tree.Refs)
}

// distinctNames fails if two of ts cannot both be on root's disk: one file to it, as it may
// ignore case or how a letter is composed, or a file and a directory. It asks the disk, making them all, empty, in scratch.
func distinctNames(root *os.Root, scratch string, ts []reassemble.BundleItem) error {
	defer root.RemoveAll(scratch)
	for _, t := range ts {
		name := filepath.Join(scratch, filepath.FromSlash(t.Name))
		err := root.MkdirAll(filepath.Dir(name), 0o755)
		if err == nil {
			var f *os.File
			if f, err = root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
				err = f.Close()
			}
		}
		if errors.Is(err, fs.ErrExist) || errors.Is(err, syscall.ENOTDIR) {
			return fmt.Errorf("%s: no room for it beside another file of the bundle on this disk, which may ignore case; nothing is written", t.Name)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", t.Name, err)
		}
	}
	return nil
}

func (c *command) unbundle() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "unbundle [-o DIR] [--have FILE]... BUNDLE",
		Short: "rebuild a bundle's files, with no store",
		Long: `Rebuild the files of BUNDLE (- for standard input; see export) in DIR, each checked
against its hash before it is put there under its name in the bundle. No file is replaced.
Each --have FILE is one the bundle was exported for a receiver of, by any name. Scratch
space in DIR, about the size of the bundle's content and the files had, is removed after.`,
	}
	dir := cmd.Flags().StringP("out", "o", ".", "write the files in DIR, made if need be")
	have := cmd.Flags().StringArray("have", nil, "a file the bundle needs (repeatable)")
	verbose := cmd.Flags().BoolP("verbose", "v", false, "log to stderr")
	cmd.RunE = c.run(func(args []string) error { return c.unbundleFiles(args, *dir, *have, *verbose) })
	return cmd
}

func (c *command) unbundleFiles(args []string, dir string, have []string, verbose bool) (err error) {
	if len(args) != 1 {
		return usageError{"unbundle takes one bundle"}
	}
	defer c.interruptible()()
	var opts []reassemble.Option
	if err := c.addLogger(&opts, verbose); err != nil {
		return err
	}
	b, done, err := openBundle(args[0])
	if err != nil {
		return err
	}
	defer done()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir) // no name in the bundle, nor link already there, leads out of it
	if err != nil {
		return err
	}
	defer root.Close()
	for _, t := range b.Targets {
		if _, err := root.Lstat(filepath.FromSlash(t.Name)); err == nil {
			return fmt.Errorf("%s exists", filepath.Join(dir, t.Name))
		}
	}
	tmp, err := os.MkdirTemp(dir, ".unbundle-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := distinctNames(root, filepath.Join(filepath.Base(tmp), "names"), b.Targets); err != nil {
		return err
	}
	none := []reassemble.DigestKind{}
	st, err := fsstore.InitWith(filepath.Join(tmp, "store"), fsstore.Settings{Hash: b.Hash, Aliases: none, OptionalAliases: none})
	if err != nil {
		return err
	}
	c.st = st
	opts = append(opts, reassemble.WithEffort(reassemble.EffortStore))
	if c.jobs > 0 {
		opts = append(opts, reassemble.WithConcurrency(c.jobs))
	}
	a := reassemble.New(st, c.reg, append(opts, c.tuned...)...)
	c.archives = append(c.archives, a)
	defer c.closeStore() // before its directory goes
	for _, p := range have {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		_, err = a.Ingest(c.ctx, f, reassemble.Hint{})
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	if _, err := a.Import(c.ctx, b, true); err != nil {
		var missing reassemble.MissingError
		if errors.As(err, &missing) {
			return fmt.Errorf("%w: pass each with --have", err)
		}
		return err
	}
	scratch := filepath.Join(filepath.Base(tmp), "file")
	for _, t := range b.Targets {
		name := filepath.FromSlash(t.Name)
		f, err := root.Create(scratch)
		if err != nil {
			return err
		}
		w := bufio.NewWriterSize(f, 1<<20)
		err = a.Build(c.ctx, t.ID, w)
		if err == nil {
			err = w.Flush()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = root.MkdirAll(filepath.Dir(name), 0o755)
		}
		if err == nil { // since the names were checked
			if _, serr := root.Lstat(name); serr == nil {
				err = fs.ErrExist
			}
		}
		if err == nil {
			err = root.Rename(scratch, name)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", t.Name, err)
		}
		fmt.Fprintf(c.stdout, "%s  %s\n", t.ID, t.Name)
	}
	return nil
}
