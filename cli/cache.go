package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	reassemble "github.com/W-Floyd/go-reassemble"
)

func (c *command) cache() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cache [ls | warm OBJECT... | pin [--whole] [--reason TEXT] OBJECT... | unpin OBJECT...]",
		Short: "list, make, pin or unpin copies of what is slow to rebuild",
		Long: `Copies are kept beside the recipes of objects too slow to rebuild as they are read, such as LZMA
streams, while the disk has room (--tune copies, copies-min-free), and are evicted, those worth
least first, when it has not. No object rests on its copy: verify, pack, gc and purge do not see
them.

ls lists them, those worth most first: identity hash, bytes, pinned, missing (pinned, but not
made for want of room) or kept, and why. warm makes those that reads of OBJECT would want. pin
does so, and has them never evicted; --whole pins OBJECT itself, however fast it is built. unpin
lets them be evicted again.`,
	}
	whole := cmd.Flags().Bool("whole", false, "pin: OBJECT itself too, not just what is slow in it")
	why := cmd.Flags().String("reason", "asked for", "pin: why, for ls")
	cmd.RunE = c.run(func(args []string) error {
		verb := "ls"
		if len(args) > 0 {
			verb, args = args[0], args[1:]
		}
		switch {
		case verb == "ls" && len(args) > 0:
			return usageError{"cache ls takes no arguments"}
		case verb == "ls", (verb == "warm" || verb == "pin" || verb == "unpin") && len(args) > 0:
		case verb == "warm", verb == "pin", verb == "unpin":
			return usageError{fmt.Sprintf("cache %s: which objects?", verb)}
		default:
			return usageError{fmt.Sprintf("cache %q: want ls, warm, pin or unpin", verb)}
		}
		st, a, err := c.open()
		if err != nil {
			return err
		}
		hs := make([]reassemble.Hash, len(args))
		for i, arg := range args {
			if hs[i], err = c.resolve(st, arg); err != nil {
				return err
			}
		}
		switch verb {
		case "warm":
			n, bytes, err := a.WarmCopies(c.ctx, hs...)
			fmt.Fprintf(c.stdout, "%d copies made, %d bytes\n", n, bytes)
			return err
		case "pin":
			n, err := a.PinCopies(c.ctx, *whole, *why, hs...)
			fmt.Fprintf(c.stdout, "%d copies pinned\n", n)
			return err
		case "unpin":
			n, err := a.UnpinCopies(c.ctx, hs...)
			fmt.Fprintf(c.stdout, "%d copies unpinned\n", n)
			return err
		}
		cs, err := a.Copies()
		if err != nil {
			return err
		}
		for _, x := range cs {
			state := "kept"
			if x.Missing {
				state = "missing"
			} else if x.Pinned {
				state = "pinned"
			}
			fmt.Fprintf(c.stdout, "%s  %d  %s  %s\n", x.ID, x.Size, state, x.Reason)
		}
		return nil
	})
	return cmd
}
