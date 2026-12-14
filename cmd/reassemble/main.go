// Command reassemble stores files as the content they hold, once, and rebuilds each
// byte-exact on demand. Run it with no arguments for usage.
package main

import (
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/cli"
	_ "github.com/W-Floyd/go-reassemble/internal/mimalloc"
)

func main() { cli.Main(builtin.Registry()) }
