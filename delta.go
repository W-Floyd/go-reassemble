package reassemble

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
)

// ZstdPatch makes and applies deltas with the zstd CLI's --patch-from. zstd's window is at
// most 2 GiB (--long=31), so a reference larger than that cannot be matched in full; larger
// images need splitting, or a tool with an unbounded source window such as xdelta3.
type ZstdPatch struct {
	Bin   string // the zstd binary; "zstd" if empty
	Level int    // 19 if zero
}

func (z ZstdPatch) bin() string {
	if z.Bin == "" {
		return "zstd"
	}
	return z.Bin
}

// Encode writes to out a delta that turns ref into target.
func (z ZstdPatch) Encode(ctx context.Context, ref, target, out string) error {
	level := z.Level
	if level == 0 {
		level = 19
	}
	return z.run(ctx, "-q", "-f", "-"+strconv.Itoa(level), "--long=31", "--patch-from="+ref, target, "-o", out)
}

// Decode applies delta to ref, writing the result to out.
func (z ZstdPatch) Decode(ctx context.Context, ref, delta, out string) error {
	return z.run(ctx, "-q", "-f", "-d", "--long=31", "--patch-from="+ref, delta, "-o", out)
}

func (z ZstdPatch) run(ctx context.Context, args ...string) error {
	if b, err := exec.CommandContext(ctx, z.bin(), args...).CombinedOutput(); err != nil {
		return fmt.Errorf("reassemble: %s: %w: %s", z.bin(), err, b)
	}
	return nil
}
