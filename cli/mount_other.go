//go:build !linux && !darwin

package cli

import "github.com/spf13/cobra"

func (c *command) mount() []*cobra.Command { return nil } // no FUSE
