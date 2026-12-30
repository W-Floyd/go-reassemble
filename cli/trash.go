package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/tree"
)

func (c *command) trash() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "trash [--retention DURATION]",
		Short: "list what was deleted and can be restored",
		Long: `List each deletion that restore can undo, oldest first: when, its number, what was deleted (blob,
recipe, or an object's paths or views), the object, a recipe's own hash, its bytes on disk, and
why. Those past the store's retention are marked expired. --retention sets that (720h unless
set), for what is in trash already too, and for what refs named before they were moved.`,
	}
	keep := cmd.Flags().String("retention", "", "set how long what is deleted is kept, such as 720h")
	cmd.RunE = c.run(func(args []string) error {
		if len(args) != 0 {
			return usageError{"trash takes no arguments"}
		}
		if *keep != "" {
			d, err := time.ParseDuration(*keep)
			if err != nil || d < 0 {
				return usageError{fmt.Sprintf("--retention %q: want a duration such as 720h", *keep)}
			}
			st, _, err := c.open()
			if err != nil {
				return err
			}
			return st.SetRetention(d)
		}
		return c.listTrash()
	})
	return cmd
}

func (c *command) listTrash() error {
	st, _, err := c.open()
	if err != nil {
		return err
	}
	return st.Trash(c.ctx, func(t reassemble.Trashed) error {
		_, err := fmt.Fprintln(c.stdout, trashLine(t))
		return err
	})
}

func trashLine(t reassemble.Trashed) string {
	s := fmt.Sprintf("%s  %d  %s  %s", t.At.UTC().Format(time.RFC3339), t.Seq, t.Kind, t.Object)
	if t.Kind == reassemble.TrashedRecipe {
		s += "  " + t.Recipe.String()
	}
	s += fmt.Sprintf("  %d  %s", t.Stored, t.Why)
	if t.Expired {
		s += "  expired"
	}
	return s
}

func (c *command) restore() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "restore OBJECT... | --since TIME | --missing",
		Short: "bring back what was deleted",
		Long: `Bring back objects from trash, with what they are built from: each named by its identity hash, or
by a ref, as it is or as it was before it was deleted. --since brings back all that was deleted
since TIME: a date, an RFC 3339 time, or a duration ago such as 2h. --missing finds the bytes of
blobs whose files are not in their place, as when an older store.db is put back. Every copy is
checked against its hash first. Refs stay as they are: objects brought back that none reaches
are listed, and the next gc deletes them again.`,
	}
	since := cmd.Flags().String("since", "", "bring back all deleted since TIME")
	missing := cmd.Flags().Bool("missing", false, "bring back the bytes of blobs whose files are gone")
	verbose := cmd.Flags().BoolP("verbose", "v", false, "log progress")
	cmd.RunE = c.run(func(args []string) error {
		ways := 0
		for _, w := range []bool{len(args) > 0, *since != "", *missing} {
			if w {
				ways++
			}
		}
		if ways != 1 {
			return usageError{"restore takes objects, --since TIME, or --missing"}
		}
		var from time.Time
		if *since != "" {
			var err error
			if from, err = parseSince(*since, time.Now()); err != nil {
				return usageError{err.Error()}
			}
		}
		var opts []reassemble.Option
		if err := c.addLogger(&opts, *verbose); err != nil {
			return err
		}
		st, a, err := c.open(opts...)
		if err != nil {
			return err
		}
		var rep reassemble.RestoreReport
		switch {
		case *missing:
			rep, err = a.RestoreMissing(c.ctx)
		case *since != "":
			rep, err = a.RestoreSince(c.ctx, from)
		default:
			var hs []reassemble.Hash
			for _, arg := range args {
				h, err := c.resolveDeleted(st, arg)
				if err != nil {
					return err
				}
				hs = append(hs, h)
			}
			rep, err = a.Restore(c.ctx, hs)
		}
		c.printRestored(rep)
		if err != nil {
			return err
		}
		if err := c.syncTrees(st, a, tree.Storage); err != nil {
			return err
		}
		if len(rep.Lost) > 0 {
			return fmt.Errorf("%d objects still do not build", len(rep.Lost))
		}
		return nil
	})
	return cmd
}

func (c *command) printRestored(rep reassemble.RestoreReport) {
	for _, t := range rep.Damaged {
		fmt.Fprintf(c.stdout, "damaged    %s\n", trashLine(t))
	}
	for _, t := range rep.Left {
		fmt.Fprintf(c.stdout, "left       %s\n", trashLine(t))
	}
	for _, h := range rep.Unreached {
		fmt.Fprintf(c.stdout, "unreached  %s\n", h)
	}
	for _, h := range rep.Lost {
		fmt.Fprintf(c.stdout, "lost       %s\n", h)
	}
	if rep.Found > 0 {
		fmt.Fprintf(c.stdout, "%d files in trash were not in its index\n", rep.Found)
	}
	fmt.Fprintf(c.stdout, "%d blobs (%d bytes) and %d recipes restored\n", rep.Blobs, rep.Bytes, rep.Recipes)
	if len(rep.Unreached) > 0 {
		fmt.Fprintf(c.stdout, "%d objects no ref reaches: name each with ref NAME OBJECT, or the next gc deletes it again\n", len(rep.Unreached))
	}
}

// resolveDeleted is resolve for an object that may be in trash, and a ref that may be deleted.
func (c *command) resolveDeleted(st *fsstore.Store, arg string) (reassemble.Hash, error) {
	h, err := c.resolve(st, arg)
	if err == nil || !errors.Is(err, reassemble.ErrNotFound) {
		return h, err
	}
	if d, derr := reassemble.ParseDigest(arg); derr == nil {
		if !d.IsIdentity(st.Identity()) {
			return h, fmt.Errorf("%w (trash is by identity hash only: see trash, and ref --history)", err)
		}
		return reassemble.ParseHash(d.Hex)
	}
	log, lerr := st.RefLog()
	if lerr != nil {
		return h, lerr
	}
	for _, r := range log { // the last one stands
		if r.Name == arg {
			h, err = r.Old, nil
		}
	}
	return h, err
}

func parseSince(s string, now time.Time) (time.Time, error) {
	if d, err := time.ParseDuration(s); err == nil && d >= 0 {
		return now.Add(-d), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation(time.DateOnly, s, time.Local); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("--since %q: want a date, an RFC 3339 time or a duration", s)
}

// olderThan is cmd's --older-than, nil if not given.
func olderThan(cmd *cobra.Command) (*time.Duration, error) {
	f := cmd.Flags().Lookup("older-than")
	if !f.Changed {
		return nil, nil
	}
	d, err := time.ParseDuration(f.Value.String())
	if err != nil || d < 0 {
		return nil, usageError{fmt.Sprintf("--older-than %q: want a duration such as 24h", f.Value)}
	}
	return &d, nil
}

func (c *command) purge() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "purge [--older-than DURATION] [--rebuild] [--dry-run] [-v]",
		Short: "destroy what has been in trash past the retention, once found unneeded",
		Long: `Destroy what has been in trash for longer than the store's retention (see trash). This is final,
and the only command that destroys what a store has record of. First all that a ref reaches is checked to
build without it, by the index: by recipes proven before, from files that are there. With --rebuild,
each such object with something in trash is also rebuilt from the disk first, and its hash checked,
which finds bytes the disk has changed, and takes as long as reading them all. The first that does not
build stops the purge, with what is left in trash kept, and is named with the refs that reach it. Interrupted, it can be
run again. --older-than takes what has been in trash for so long instead, for this once: 0s is all of it.
What refs named until they were moved or deleted within the retention must build all the same, unless
gc --older-than has put it in trash.
--dry-run does the first check, and says what would be destroyed.`,
	}
	cmd.Flags().String("older-than", "", "destroy what has been in trash for so long, such as 24h, not the retention")
	rebuild := cmd.Flags().Bool("rebuild", false, "rebuild each object from the disk before what is in trash of it goes")
	dry := cmd.Flags().Bool("dry-run", false, "rebuild and destroy nothing, report what would be")
	verbose := cmd.Flags().BoolP("verbose", "v", false, "log progress")
	cmd.RunE = c.run(func(args []string) error {
		if len(args) != 0 {
			return usageError{"purge takes no arguments"}
		}
		o := reassemble.PurgeOptions{DryRun: *dry, Rebuild: *rebuild}
		var err error
		if o.Older, err = olderThan(cmd); err != nil {
			return err
		}
		var opts []reassemble.Option
		if err := c.addLogger(&opts, *verbose); err != nil {
			return err
		}
		_, a, err := c.open(opts...)
		if err != nil {
			return err
		}
		start := time.Now()
		rep, err := a.Purge(c.ctx, o)
		for _, f := range rep.Failed {
			fmt.Fprintf(c.stdout, "does not build  %s  %v\n", f.Object, f.Err)
			for _, r := range f.Refs {
				fmt.Fprintf(c.stdout, "  reached by %s\n", r)
			}
			fmt.Fprintf(c.stdout, "  to bring back what was deleted of it: %s --store %s restore %s\n", c.name, c.storeDir, f.Object)
		}
		built, gone := "build without it", "destroyed"
		if *rebuild {
			built = "rebuilt"
		}
		if *dry {
			gone = "would be destroyed"
			if *rebuild {
				built = "to be rebuilt"
			}
		}
		fmt.Fprintf(c.stdout, "%d objects (%d bytes) %s; %d blobs, %d recipes, %d bytes on disk, %s; %d deletions still needed, %s\n",
			rep.Proven, rep.ProvenBytes, built, rep.Blobs, rep.Recipes, rep.Freed, gone, rep.Waiting, time.Since(start).Round(time.Millisecond))
		return err
	})
	return cmd
}

func (c *command) sweep() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sweep [--dry-run]",
		Short: "destroy files the store has no record of, whose objects build without them",
		Long: `Destroy the files under the store's blobs/ that its index has no record of: once left behind
by ingests, and by processes that died; gc does not see them. This is final. Only the files of
objects that build without them go, by the index: nothing is rebuilt. A file of any other may
be its last copy: it is kept, and listed. The store may be in use meanwhile. stats counts these
files; --dry-run says which would go, and their bytes.`,
	}
	dry := cmd.Flags().Bool("dry-run", false, "destroy nothing, report what would be")
	cmd.RunE = c.run(func(args []string) error {
		if len(args) != 0 {
			return usageError{"sweep takes no arguments"}
		}
		_, a, err := c.open()
		if err != nil {
			return err
		}
		rep, err := a.Sweep(c.ctx, reassemble.SweepOptions{DryRun: *dry})
		for _, l := range rep.Kept {
			fmt.Fprintf(c.stdout, "kept  %s  %d\n", l.ID, l.Stored)
		}
		gone := "destroyed"
		if *dry {
			gone = "would be destroyed"
		}
		fmt.Fprintf(c.stdout, "%d files (%d bytes) %s; %d (%d bytes) kept, their objects not building without them\n",
			rep.Files, rep.Bytes, gone, len(rep.Kept), rep.KeptBytes)
		return err
	})
	return cmd
}
