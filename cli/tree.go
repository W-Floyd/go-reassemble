package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/tree"
)

func (c *command) tree(args []string) error {
	fl := flag.NewFlagSet("tree", flag.ContinueOnError)
	fl.SetOutput(c.stderr)
	dry := fl.Bool("n", false, "")
	rm := fl.Bool("rm", false, "")
	if err := fl.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	st, a, err := c.open()
	if err != nil {
		return err
	}
	if fl.NArg() == 0 {
		if *dry || *rm {
			return usageError{"tree -n and -rm take a directory"}
		}
		dirs, err := st.Trees()
		for _, d := range dirs {
			fmt.Fprintln(c.stdout, d)
		}
		return err
	}
	dir, err := filepath.Abs(fl.Arg(0))
	if err != nil {
		return err
	}
	switch {
	case *dry:
		return c.dryTree(st, fl.Args()[1:])
	case fl.NArg() > 1:
		return usageError{"tree keeps every ref; only -n takes refs"}
	case *rm:
		return st.RemoveTree(dir)
	}
	rep, err := tree.Sync(c.ctx, st, a, dir, tree.Full, c.stderr)
	// Kept once it is a tree, even if this sync stopped short: the next one finishes it.
	if _, serr := os.Stat(filepath.Join(dir, tree.Manifest)); serr == nil {
		err = errors.Join(err, st.AddTree(dir))
	}
	fmt.Fprintln(c.stdout, rep)
	return err
}

// dryTree reports what a tree of refs (all by default) would hold, writing nothing.
func (c *command) dryTree(st *fsstore.Store, names []string) error {
	refs, err := st.Refs()
	if err != nil {
		return err
	}
	if len(names) == 0 {
		for n := range refs {
			names = append(names, n)
		}
		slices.Sort(names)
	}
	var files, clashes int
	for _, name := range names {
		h, ok := refs[name]
		if !ok {
			return fmt.Errorf("%w: ref %s", reassemble.ErrNotFound, name)
		}
		fs, _, n, err := tree.Walk(st, name, h, c.stderr)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		fmt.Fprintf(c.stdout, "%s  %d files\n", name, len(fs))
		files += len(fs)
		clashes += n
	}
	fmt.Fprintf(c.stdout, "%d files, %d name clashes\n", files, clashes)
	return nil
}

// syncTrees brings the store's trees in step after a command changed it.
func (c *command) syncTrees(st *fsstore.Store, a *reassemble.Archive, mode tree.Mode) error {
	dirs, err := st.Trees()
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range dirs {
		rep, err := tree.Sync(c.ctx, st, a, d, mode, c.stderr)
		fmt.Fprintf(c.stderr, "tree %s: %s\n", d, rep)
		if err != nil {
			errs = append(errs, fmt.Errorf("tree %s: %w", d, err))
		}
	}
	return errors.Join(errs...)
}
