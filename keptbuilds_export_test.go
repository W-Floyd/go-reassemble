package reassemble

import "context"

// KeptBuilds is what a new session is told of h by what is kept of those before.
func (a *Archive) KeptBuilds(ctx context.Context, h Hash) (bool, error) {
	return a.kept.builds(ctx, a, h, map[Hash]bool{})
}
