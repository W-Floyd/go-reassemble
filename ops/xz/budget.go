package xz

import (
	"context"

	"github.com/W-Floyd/go-reassemble/internal/membudget"
)

// DefaultMemory is SetMemory's default.
const DefaultMemory = 8 << 30

// held bounds what searches for a file's encoder and builds' encoders past each one's first hold,
// by estimate.
var held = membudget.New(DefaultMemory)

// SetMemory sets the bytes of that, across the process. A search waits for its share. No build
// does, which could be on a build of its own input: short of memory, it runs fewer at once.
func SetMemory(n int64) { held.Resize(n) }

// Reserve waits for n bytes of SetMemory, until release. One over all of it goes alone. Who holds
// them must wait for no other object.
func Reserve(ctx context.Context, n int64) (release func(), err error) {
	return held.Acquire(ctx, n)
}

// EncoderMemory is about what one encoder holds, as measured: a match finder's tables, and the
// links of each byte in the dictionary.
func EncoderMemory(dict uint32, plain int64) int64 {
	return 9*int64(dict)/4 + 11*min(int64(dict), plain) + 1<<20
}
