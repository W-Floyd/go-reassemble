//go:build linux || darwin

package cli

import (
	"fmt"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/mount"
)

func (c *command) mount() []*cobra.Command {
	cmd := &cobra.Command{
		Use:   "mount [--prefix REFS] [--settle 5s] [--ingests 4] [--pack 1m] [--http ADDR] [--http-readonly ADDR] [-v] DIR",
		Short: "mount the refs as a directory that decomposes what is put in it",
		Long: `Mount the store's refs at DIR, an empty directory, as files that can be read, written,
renamed and deleted, until interrupted or unmounted. A file written is kept as it is under
STORE/mount, and read from there, until no one has had it open for writing for --settle; it is
then ingested, rebuilt from the store to check it, named by a ref, and its copy deleted. What a
stopped mount had not got to, the next one does. Once files have been stored and nothing has
happened for --pack, the whole store is packed, as pack does, until the next file is ingested;
what deltas replace is in trash until purge. Deleting a file deletes its ref: ref --history
and restore bring it back.

--http serves an admin page: it shows what the mount is doing, browses the store, pauses, packs,
and brings back files deleted or replaced. --http-readonly serves another, at an address of its
own, that only browses the store and shows its totals; keys and passwords in recipes are left
out, though what they decrypted can be read. Neither asks for a password, and both show every
ref, whatever --prefix: give --http an address only you can reach, such as 127.0.0.1:8080.

It needs FUSE: /dev/fuse, and fusermount3 unless root, on Linux; macFUSE on macOS.`,
	}
	f := cmd.Flags()
	var o mount.Options
	f.StringVar(&o.Prefix, "prefix", "", "mount only the refs under REFS/")
	f.DurationVar(&o.Settle, "settle", 5*time.Second, "how long a file must go unwritten before it is ingested")
	f.IntVar(&o.Ingests, "ingests", 4, "files to ingest at once")
	verify := f.Bool("verify", true, "rebuild each file from the store before deleting its copy")
	f.DurationVar(&o.Pack, "pack", time.Minute, "how long nothing must happen before what was stored is packed; 0: never")
	f.StringVar(&o.HTTP, "http", "", "serve the admin page at HOST:PORT")
	f.StringVar(&o.HTTPReadOnly, "http-readonly", "", "serve the read-only page at HOST:PORT")
	f.BoolVar(&o.AllowOther, "allow-other", false, "let other users in (user_allow_other in /etc/fuse.conf, unless root)")
	verbose := f.BoolP("verbose", "v", false, "log progress")
	cmd.RunE = c.run(func(args []string) error {
		switch {
		case len(args) != 1:
			return usageError{"mount takes one directory"}
		case o.Ingests < 1 || o.Settle < 0 || o.Pack < 0:
			return usageError{"mount: --ingests must be 1 or more, --settle and --pack 0 or more"}
		case *c.global.readOnly:
			return usageError{"mount writes to the store: it does not go with --read-only"}
		}
		opts := []reassemble.Option{reassemble.WithIngestProofs(true)}
		if err := c.addLogger(&opts, *verbose); err != nil {
			return err
		}
		st, a, err := c.open(opts...)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(c.ctx, syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		o.SkipVerify = !*verify
		o.Logf = func(format string, args ...any) { fmt.Fprintf(c.stdout, format+"\n", args...) }
		return mount.Serve(ctx, st, a, args[0], o)
	})
	return []*cobra.Command{cmd}
}
