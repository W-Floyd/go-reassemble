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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"sync/atomic"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
)

var ID = reassemble.OpID{Name: "hdiffpatch", Version: 1}

func init() {
	reassemble.RegisterNative(func() reassemble.Native { return reassemble.Native{Live: hdiffpatch.Live()} })
}

type Params struct{}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Kept as the difference from a similar file"
}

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

// Build reads a stored base whole into memory, once in order, then the patch once in order.
// The patch reads the base at random, a cover at a time, and covers can be tens of bytes: read
// where it is stored, each decoded a 1 MiB frame, 87 GB read for a 2 GB target. A base that is
// built is read as it is built, from a temporary file the archive shares between its readers:
// read whole, a 340 MB base was rebuilt for each of the 61 deltas against it.
func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	if err := parse(params); err != nil {
		return err
	}
	if !inputs[0].Stored() {
		base, err := inputs[0].ReaderAt()
		if err != nil {
			return err
		}
		return patch(ctx, base, inputs, size, w)
	}
	buf := hdiffpatch.NewBuffer(int(inputs[0].Size()))
	defer buf.Free()
	base := buf.Bytes()
	br, err := inputs[0].Open()
	if err != nil {
		return err
	}
	_, err = io.ReadFull(br, base)
	br.Close()
	if err != nil {
		return fmt.Errorf("reading base: %w", err)
	}
	return patch(ctx, bytes.NewReader(base), inputs, size, w)
}

func patch(ctx context.Context, base io.ReaderAt, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := inputs[1].Open()
	if err != nil {
		return err
	}
	defer p.Close()
	bw := bufio.NewWriterSize(&ctxWriter{ctx, w}, 1<<20)
	if _, err := hdiffpatch.Patch(base, inputs[0].Size(), bufio.NewReaderSize(p, 1<<20), inputs[1].Size(), size, bw); err != nil {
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

// HoldsBase is whether the base is stored: Build reads a stored base into memory.
func (Op) HoldsBase(stored bool) bool { return stored }

// Differ makes hdiffpatch@1 patches for the archive's delta search with HDiffPatch's
// in-memory diff.
type Differ struct{}

func (Differ) Op() reassemble.OpID { return ID }

func (Differ) Parallel() string { return "Diff and AloneSize on several threads" }

// diffing counts the Diffs running, which share the CPUs.
var diffing atomic.Int32

// Diff copies base and target into C memory unless Alloc made them, which it scrambles.
func (Differ) Diff(base, target []byte) ([]byte, any, error) {
	n := diffing.Add(1)
	defer diffing.Add(-1)
	p, err := hdiffpatch.Diff(base, target, threadsFor(int(n)))
	return p, Params{}, err
}

// DiffThreads is Diff on threads threads, for diffs run side by side.
func (Differ) DiffThreads(base, target []byte, threads int) ([]byte, any, error) {
	diffing.Add(1)
	defer diffing.Add(-1)
	p, err := hdiffpatch.Diff(base, target, threads)
	return p, Params{}, err
}

// EncodeMemoryThreads is what DiffThreads holds beyond base and target.
func (Differ) EncodeMemoryThreads(base, target int64, threads int) int64 {
	return hdiffpatch.DiffMemoryThreads(base, target, threads) - base - target
}

// Alloc gives memory outside the Go heap that Diff takes without copying, and scrambles.
func (Differ) Alloc(n int) ([]byte, func()) {
	b := hdiffpatch.NewBuffer(n)
	return b.Bytes(), b.Free
}

// AloneSize is the target compressed by zstd at the patch's level and window, on threads().
func (Differ) AloneSize(r io.Reader, n int64) (int64, error) {
	return hdiffpatch.AloneSize(r, n, threads())
}

// EncodeMemory is what Diff holds beyond base and target.
func (Differ) EncodeMemory(base, target int64) int64 {
	return hdiffpatch.DiffMemory(base, target) - base - target
}

// CMemory is how much of what this differ holds is outside the Go heap right now.
func (Differ) CMemory() int64 { return hdiffpatch.Live() }

// threads is how many threads AloneSize compresses with.
func threads() int { return min(runtime.GOMAXPROCS(0), hdiffpatch.ZstdThreads) }

// threadsFor is a Diff's share of the CPUs while n run, as pack's tail runs one large pair
// at a time. Most of a large diff is the search, bound by memory latency more than by cores;
// on the 40-core server a 2 GB pair took 303s on 8 threads, 166-183s on 32.
func threadsFor(n int) int {
	return max(1, min(runtime.GOMAXPROCS(0)/max(n, 1), hdiffpatch.MaxThreads))
}
