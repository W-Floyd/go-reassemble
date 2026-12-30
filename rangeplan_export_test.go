package reassemble

import "context"

// ReadBuilt reads b of h from off as an analyzer of a stored object does.
func ReadBuilt(ctx context.Context, a *Archive, h Hash, size int64, b []byte, off int64) error {
	o := &builtObject{a: a, ctx: ctx, h: h, d: Digests{h, size}}
	defer o.discard()
	return readFull(o, b, off)
}
