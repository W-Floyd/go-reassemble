package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/spf13/cobra"

	"github.com/W-Floyd/go-reassemble/browse"
)

func (c *command) serve() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "serve [--addr HOST:PORT]",
		Short: "browse the store in a web browser (for development)",
		Long: `Serve a page to browse the store's refs and the objects inside them, and download any,
with the JSON API it uses (docs at /docs). For development: no authentication, so it listens
on localhost unless --addr says otherwise.`,
	}
	addr := cmd.Flags().String("addr", "127.0.0.1:8080", "address to listen on")
	cmd.RunE = c.run(func(args []string) error {
		if len(args) != 0 {
			return usageError{"serve takes no arguments"}
		}
		_, a, err := c.open()
		if err != nil {
			return err
		}
		l, err := net.Listen("tcp", *addr)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: browse.Handler(a), ReadHeaderTimeout: 10 * time.Second}
		fmt.Fprintf(c.stdout, "serving the store at http://%s/ (Ctrl-C stops)\n", l.Addr())
		go func() {
			<-c.ctx.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			srv.Shutdown(ctx)
		}()
		if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	})
	return cmd
}
