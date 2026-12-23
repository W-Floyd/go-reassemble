package cli

import (
	"context"
	"io"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// Option changes the command Main and Run run, for a consumer's binary.
type Option func(*command)

// WithName is the command's name (default reassemble): in its help, errors and version, in
// the recipes it writes, and, upper case, as the prefix of its environment variables
// (my-tool reads MY_TOOL_STORE, not REASSEMBLE_STORE).
func WithName(name string) Option { return func(c *command) { c.name = name } }

// WithCommands adds the commands fn returns. fn is called once a run, before the command line
// is read.
func WithCommands(fn func(*App) []*cobra.Command) Option {
	return func(c *command) { c.extra = append(c.extra, fn) }
}

// App is what a consumer's own commands share with the built-in ones.
type App struct{ c *command }

// RunE is a cobra command's RunE: fn runs with the global flags in effect, and the store
// Open opened is closed after it.
func (a *App) RunE(fn func(ctx context.Context, args []string) error) func(*cobra.Command, []string) error {
	return a.c.run(func(args []string) error { return fn(a.c.ctx, args) })
}

// Open opens the store --store names, with the registry and the global flags' settings. Only
// in a RunE's fn, which it must not outlive.
func (a *App) Open(opts ...reassemble.Option) (*fsstore.Store, *reassemble.Archive, error) {
	return a.c.open(opts...)
}

// Stdout and Stderr are where the command writes.
func (a *App) Stdout() io.Writer { return a.c.stdout }
func (a *App) Stderr() io.Writer { return a.c.stderr }

// UsageError is an error that prints the command's help, and exits 2.
func UsageError(msg string) error { return usageError{msg} }

const defaultName = "reassemble"

var notEnv = regexp.MustCompile(`[^A-Z0-9]+`)

// env is the environment variable of a global flag, or with "" the prefix of them all.
func (c *command) env(flag string) string {
	return notEnv.ReplaceAllString(strings.ToUpper(c.name+"_"+flag), "_")
}
