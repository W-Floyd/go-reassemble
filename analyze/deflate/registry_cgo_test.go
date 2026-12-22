//go:build cgo

package deflate_test

import (
	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
)

func registry() *reassemble.Registry { return builtin.Registry() }
