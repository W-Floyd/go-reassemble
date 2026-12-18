// Package zstddelta makes zstd deltas in process, as the zstd-patch@1 op (removed: hdiffpatch
// made smaller deltas of every real pair) once did, for the spikes that compare against them.
// A delta is a zstd frame with base as its raw-content dictionary: `zstd -d --patch-from=base`
// decodes it.
package zstddelta

import (
	"bytes"
	"fmt"
	"math/bits"

	"github.com/klauspost/compress/zstd"
)

// Encode makes a delta that turns base into target, and returns the window log it needs.
// The encoder's window stops at 512 MiB.
func Encode(base, target []byte) ([]byte, int, error) {
	need := max(len(base)+len(target), zstd.MinWindowSize)
	if need > zstd.MaxWindowSize {
		return nil, 0, fmt.Errorf("zstddelta: %d bytes of base and target exceed the in-process window", need)
	}
	wl := bits.Len(uint(need - 1))
	level := zstd.SpeedBestCompression
	if need < 1<<20 { // the best level's match tables cost far more than a small encode
		level = zstd.SpeedBetterCompression
	}
	opts := []zstd.EOption{zstd.WithEncoderLevel(level), zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(1 << wl)}
	if base != nil {
		opts = append(opts, zstd.WithEncoderDictRaw(0, base))
	}
	e, err := zstd.NewWriter(nil, opts...)
	if err != nil {
		return nil, 0, err
	}
	defer e.Close()
	out := e.EncodeAll(target, make([]byte, 0, len(target)+len(target)>>7+1<<10))
	if len(out) < cap(out)/2 {
		out = bytes.Clone(out)
	}
	return out, wl, nil
}
