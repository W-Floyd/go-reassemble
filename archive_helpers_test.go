package reassemble_test

import (
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/buildtest"
)

// newArchive is reassemble.New, closed when tb ends.
func newArchive(tb testing.TB, st reassemble.Store, reg *reassemble.Registry, opts ...reassemble.Option) *reassemble.Archive {
	a := reassemble.New(st, reg, opts...)
	tb.Cleanup(func() { a.Close() })
	buildtest.AtEnd(tb, a)
	return a
}
