package reassemble

import (
	"context"
	"io"
)

// AheadHeld is how much of build-ahead's budget is in use.
func AheadHeld() int64 {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	return budget.used
}

// BuildChecked builds h as Verify does to find what is wrong, each object built checked.
func (a *Archive) BuildChecked(ctx context.Context, h Hash, w io.Writer) error {
	n, err := a.planner().plan(h)
	if err != nil {
		return err
	}
	_, err = a.execPlanned(withInnerChecks(ctx), n, w, digestID)
	return err
}
