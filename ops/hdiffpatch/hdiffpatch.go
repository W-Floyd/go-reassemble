// Package hdiffpatch is the hdiffpatch@1 op: inputs [base, patch]; the output is the patch
// applied to base by HDiffPatch's patch_single_stream, as `hpatchz base patch out` does.
//
// The patch is HDiffPatch's single compressed diff (header "HDIFFSF20"), compressed with
// zstd (compress type "zstd") or not at all, as HDiffPatch 5.1.3 (internal/hdiffpatch)
// writes it. Any such patch builds, whatever made it: hdiffz -SD with -m or -s, at any zstd
// level and window up to 2^30, and any step up to 64 MiB.
//
// Params: {}.
package hdiffpatch

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"runtime"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
)

var ID = reassemble.OpID{Name: "hdiffpatch", Version: 1}

type Params struct{}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 400e6} }

func parse(params json.RawMessage) error {
	var p map[string]json.RawMessage
	if err := json.Unmarshal(params, &p); err != nil {
		return err
	}
	if len(p) > 0 {
		return fmt.Errorf("unknown params %s", params)
	}
	return nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if err := parse(params); err != nil {
		return err
	}
	if len(inputs) != 2 {
		return fmt.Errorf("want inputs [base, patch], got %d", len(inputs))
	}
	return nil
}

// Build reads the base at random, built to a temporary file first if it is not stored, and
// the patch once in order: it holds DecodeMemory, not the base.
func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	if err := parse(params); err != nil {
		return err
	}
	base, err := inputs[0].ReaderAt()
	if err != nil {
		return err
	}
	patch, err := inputs[1].Open()
	if err != nil {
		return err
	}
	defer patch.Close()
	bw := bufio.NewWriterSize(&ctxWriter{ctx, w}, 1<<20)
	if _, err := hdiffpatch.Patch(base, inputs[0].Size(), bufio.NewReaderSize(patch, 1<<20), inputs[1].Size(), size, bw); err != nil {
		return err
	}
	return bw.Flush()
}

// ctxWriter stops a build when its context ends: the patch loop runs in C.
type ctxWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c *ctxWriter) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.w.Write(p)
}

// DecodeMemory is about what Build holds: its step and caches, and zstd's window.
func (Op) DecodeMemory(base, target int64) int64 { return hdiffpatch.PatchMemory() + 2<<20 }

// HoldsBase is false: Build reads the base where it is stored, or from a temporary file.
func (Op) HoldsBase() bool { return false }

// Differ makes hdiffpatch@1 patches for the archive's delta search with HDiffPatch's
// in-memory diff.
type Differ struct{}

func (Differ) Op() reassemble.OpID { return ID }

// Diff copies base and target into C memory unless Alloc made them, which it scrambles.
func (Differ) Diff(base, target []byte) ([]byte, any, error) {
	p, err := hdiffpatch.Diff(base, target, threads())
	return p, Params{}, err
}

// Alloc gives memory outside the Go heap that Diff takes without copying, and scrambles.
func (Differ) Alloc(n int) ([]byte, func()) {
	b := hdiffpatch.NewBuffer(n)
	return b.Bytes(), b.Free
}

// AloneSize is the target compressed by zstd at the patch's level and window.
func (Differ) AloneSize(r io.Reader, n int64) (int64, error) { return hdiffpatch.AloneSize(r, n) }

// EncodeMemory is what Diff holds beyond base and target.
func (Differ) EncodeMemory(base, target int64) int64 {
	return hdiffpatch.DiffMemory(base, target) - base - target
}

// CMemory is how much of what this differ holds is outside the Go heap right now.
func (Differ) CMemory() int64 { return hdiffpatch.Live() }

// threads is how many threads one diff searches with: deltas run a few at a time, and the
// suffix sort of a large base is the longest step of a pack.
func threads() int { return min(runtime.GOMAXPROCS(0), 4) }
