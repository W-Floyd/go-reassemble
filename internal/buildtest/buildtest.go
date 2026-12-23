// Package buildtest checks, for tests, that no pass left a store unable to build what it holds.
package buildtest

import (
	"context"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// AtEnd fails tb if, when it ends, an object of a's store does not build. What is lost stays
// lost, so that covers every step of the test. A store closed by then is not checked.
func AtEnd(tb testing.TB, a *reassemble.Archive) {
	tb.Cleanup(func() {
		if rep, err := a.Unbuildable(context.Background()); err == nil && len(rep.Objects) > 0 {
			tb.Errorf("left unbuildable: %v", rep.Objects)
		}
	})
}
