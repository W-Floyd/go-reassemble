package reassemble

import "context"

// ReadBuilt reads b of h from off as an analyzer of a stored object does.
func ReadBuilt(ctx context.Context, a *Archive, h Hash, size int64, b []byte, off int64) error {
	o := &builtObject{a: a, ctx: ctx, h: h, d: Digests{h, size}}
	defer o.discard()
	return readFull(o, b, off)
}

// ReadBuiltBack reads h past its head and then its head, as ReadBuilt does, and is whether the
// head was built apart from the rest.
func ReadBuiltBack(ctx context.Context, a *Archive, h Hash, size int64, head []byte) (bool, error) {
	o := &builtObject{a: a, ctx: ctx, h: h, d: Digests{h, size}}
	defer o.discard()
	if err := readFull(o, make([]byte, size), 0); err != nil {
		return false, err
	}
	err := readFull(o, head, 0)
	return o.head != nil, err
}
