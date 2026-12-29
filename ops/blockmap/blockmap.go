// Package blockmap is the blockmap@1 op: an image as zeros overlaid with runs of its
// inputs' blocks. What the runs do not cover (filesystem metadata) comes out as zeros, for a
// delta to correct.
//
// Params: {"block_size": n, "runs": [[block, input, input_block, count], ...]}, or with the
// runs moved to an input, {"block_size": n, "runs_input": i}, input i then holding
// little-endian int64 quadruples. Runs are sorted by block and do not overlap. An input's
// last partial block is zero-padded, as filesystems store it.
package blockmap

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "blockmap", Version: 1}

// DefaultBlockSize is ext4's usual block size, and the alignment file data has in most
// filesystem images.
const DefaultBlockSize = 4096

// Run says Count blocks of the image from Block on are blocks of input Input from
// InputBlock on.
type Run struct{ Block, Input, InputBlock, Count int64 }

func (r Run) MarshalJSON() ([]byte, error) {
	return json.Marshal([4]int64{r.Block, r.Input, r.InputBlock, r.Count})
}

func (r *Run) UnmarshalJSON(b []byte) error {
	var a [4]int64
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	*r = Run{a[0], a[1], a[2], a[3]}
	return nil
}

type Params struct {
	BlockSize int64  `json:"block_size"`
	Runs      []Run  `json:"runs,omitempty"`
	RunsInput *int64 `json:"runs_input,omitempty"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Filesystem images laid out from their files"
}

func (Op) RangeCost() string {
	return "the inputs' bytes in the range, reading only the runs that cover it"
}
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1e9} }

func parse(params json.RawMessage) (Params, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, err
	}
	if p.BlockSize <= 0 {
		return p, errors.New("block_size must be positive")
	}
	if (p.RunsInput != nil) == (p.Runs != nil) {
		return p, errors.New("want exactly one of runs and runs_input")
	}
	return p, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	if p.RunsInput != nil {
		i := *p.RunsInput
		if i < 0 || i >= int64(len(inputs)) || inputs[i]%32 != 0 {
			return fmt.Errorf("runs_input %d is not an input of whole runs", i)
		}
		return nil // the runs are checked as they are read
	}
	return checkRuns(p.Runs, p.BlockSize, inputs, size)
}

func checkRuns(runs []Run, bs int64, inputs []int64, size int64) error {
	var next int64
	for i, r := range runs {
		switch {
		case r.Count <= 0 || r.Block < next || r.InputBlock < 0:
			return fmt.Errorf("run %d is empty, out of order or overlapping", i)
		case r.Input < 0 || r.Input >= int64(len(inputs)):
			return fmt.Errorf("run %d: no input %d", i, r.Input)
		case r.Block+r.Count > size/bs:
			return fmt.Errorf("run %d ends past the image", i)
		case r.InputBlock*bs >= inputs[r.Input] || (r.InputBlock+r.Count-1)*bs >= inputs[r.Input]:
			return fmt.Errorf("run %d reads past input %d", i, r.Input)
		}
		next = r.Block + r.Count
	}
	return nil
}

// Build streams each input built on demand once, in image order, so that most files in an
// image, one extent each or fragmented in order, need no scratch space.
func (o Op) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	segs, err := o.Layout(params, inputs, size)
	if err != nil {
		return err
	}
	return reassemble.CopySegments(ctx, env, inputs, segs, w)
}

// BuildRange writes [off, off+n) of the image, reading each run it overlaps from its
// input's range: the same bytes Build writes there. When the runs are in an input, only
// the runs covering the range are read, through that input's ReaderAt: reading the whole
// runs input would rebuild a built one on every range request, which is what Ranged
// exists to avoid.
func (o Op) BuildRange(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	if p.RunsInput != nil {
		return o.buildRangeFromRuns(ctx, p, inputs, size, off, n, w)
	}
	segs, err := o.Layout(params, inputs, size)
	if err != nil {
		return err
	}
	return reassemble.CopySegmentsRange(ctx, inputs, segs, off, n, w)
}

// buildRangeFromRuns serves [off, off+n) when the runs are an input: it reads only the
// runs overlapping the range from the runs input's ReaderAt, and lays them out as segments
// of the inputs they name. The runs are sorted by block and do not overlap, so the ones
// overlapping [off, off+n) are a contiguous slice found by binary search.
func (o Op) buildRangeFromRuns(ctx context.Context, p Params, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	if off < 0 || n < 0 || off > size || n == 0 {
		return reassemble.CopySegmentsRange(ctx, inputs, nil, off, n, w)
	}
	end := min(off+n, size)
	bs := p.BlockSize
	first, last := off/bs, (end-1)/bs // blocks the range touches, inclusive
	rin := inputs[*p.RunsInput]
	ra, err := rin.ReaderAt()
	if err != nil {
		return err
	}
	numRuns := rin.Size() / 32
	// lo is the first run starting after block first-1; the run overlapping first, if any,
	// is lo-1. Binary search over starts.
	lo, hi := int64(0), numRuns
	for lo < hi {
		mid := lo + (hi-lo)/2
		r, err := readRunAt(ra, mid)
		if err != nil {
			return err
		}
		if r.Block < first {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	start := max(lo-1, 0)

	var runs []Run
	for i := start; i < numRuns; i++ {
		r, err := readRunAt(ra, i)
		if err != nil {
			return err
		}
		if r.Block > last {
			break
		}
		runs = append(runs, r)
	}
	segs, err := segments(runs, bs, inputs, size, first*bs)
	if err != nil {
		return err
	}
	return reassemble.CopySegmentsRange(ctx, inputs, segs, off, n, w)
}

// readRunAt reads the run at index i of the runs input.
func readRunAt(ra io.ReaderAt, i int64) (Run, error) {
	var b [32]byte
	if _, err := ra.ReadAt(b[:], i*32); err != nil {
		return Run{}, err
	}
	return Run{
		int64(binary.LittleEndian.Uint64(b[:])), int64(binary.LittleEndian.Uint64(b[8:])),
		int64(binary.LittleEndian.Uint64(b[16:])), int64(binary.LittleEndian.Uint64(b[24:])),
	}, nil
}

// segments lays out runs as segments of the outputs' inputs, starting at output offset
// origin: what Layout does, for the slice of runs covering a range. Runs before origin are
// not passed, so a run overlapping origin must start before it and is clipped to it.
func segments(runs []Run, bs int64, inputs []reassemble.Input, size, origin int64) ([]reassemble.Segment, error) {
	var out []reassemble.Segment
	zeros := func(n int64) {
		if n > 0 {
			out = append(out, reassemble.Segment{Input: -1, Len: n})
		}
	}
	// laidOut is the output offset the segments so far end at. It must start at zero:
	// cutSegments walks the output from its start, and the runs before origin are not
	// passed here. A run that begins before origin is clipped to it, and the bytes before
	// it are zeros, as Layout writes them.
	var pos int64
	for _, r := range runs {
		if r.Count <= 0 || r.Input < 0 || r.Input >= int64(len(inputs)) {
			return nil, fmt.Errorf("run at block %d is empty or names no input", r.Block)
		}
		start, end := r.Block*bs, (r.Block+r.Count)*bs
		if end < origin {
			continue
		}
		if start < origin {
			// the run begins before the range: clip its start to origin
			start = origin
		}
		if start < pos || end > size {
			return nil, fmt.Errorf("run at block %d is out of order or past the image", r.Block)
		}
		zeros(start - pos)
		o := r.InputBlock*bs + (start - r.Block*bs)
		n := min(end-start, max(inputs[r.Input].Size()-o, 0))
		if n > 0 {
			out = append(out, reassemble.Segment{Input: r.Input, Off: o, Len: n})
		}
		zeros(end - start - n)
		pos = end
	}
	zeros(size - pos)
	return out, nil
}

// resolve is params' runs, read from their input if they are in one.
func resolve(params json.RawMessage, inputs []reassemble.Input, size int64) (Params, []Run, error) {
	p, err := parse(params)
	if err != nil || p.RunsInput == nil {
		return p, p.Runs, err
	}
	runs, err := readRuns(inputs[*p.RunsInput])
	if err != nil {
		return p, nil, err
	}
	sizes := make([]int64, len(inputs))
	for i, in := range inputs {
		sizes[i] = in.Size()
	}
	return p, runs, checkRuns(runs, p.BlockSize, sizes, size)
}

// Layout is what Build writes: zeros between runs, and each run's input blocks, zeros past
// the input's end.
func (Op) Layout(params json.RawMessage, inputs []reassemble.Input, size int64) ([]reassemble.Segment, error) {
	p, runs, err := resolve(params, inputs, size)
	if err != nil {
		return nil, err
	}
	var out []reassemble.Segment
	zeros := func(n int64) {
		if n > 0 {
			out = append(out, reassemble.Segment{Input: -1, Len: n})
		}
	}
	var pos int64
	for _, r := range runs {
		start, end := r.Block*p.BlockSize, (r.Block+r.Count)*p.BlockSize
		if start < pos || end > size {
			return nil, fmt.Errorf("run at block %d is out of order or past the image", r.Block)
		}
		zeros(start - pos)
		off := r.InputBlock * p.BlockSize
		n := min(end-start, max(inputs[r.Input].Size()-off, 0))
		if n > 0 {
			out = append(out, reassemble.Segment{Input: r.Input, Off: off, Len: n})
		}
		zeros(end - start - n)
		pos = end
	}
	zeros(size - pos)
	return out, nil
}

// Build writes the image: zeros, overlaid with each run copied from its input. Op.Build
// writes the same bytes, reading its inputs as streams where it can.
func Build(ctx context.Context, w io.Writer, size, bs int64, runs []Run, open func(input int64) (io.ReaderAt, error)) error {
	var pos int64
	for _, r := range runs {
		if err := ctx.Err(); err != nil {
			return err
		}
		start, end := r.Block*bs, (r.Block+r.Count)*bs
		if start < pos || end > size {
			return fmt.Errorf("run at block %d is out of order or past the image", r.Block)
		}
		if err := writeZeros(w, start-pos); err != nil {
			return err
		}
		ra, err := open(r.Input)
		if err != nil {
			return err
		}
		n, err := io.Copy(w, io.NewSectionReader(ra, r.InputBlock*bs, end-start))
		if err != nil {
			return err
		}
		if err := writeZeros(w, end-start-n); err != nil { // the input's padded last block
			return err
		}
		pos = end
	}
	return writeZeros(w, size-pos)
}

var zeros = make([]byte, 1<<20)

func writeZeros(w io.Writer, n int64) error {
	for n > 0 {
		k := min(n, int64(len(zeros)))
		if _, err := w.Write(zeros[:k]); err != nil {
			return err
		}
		n -= k
	}
	return nil
}

func readRuns(in reassemble.Input) ([]Run, error) {
	r, err := in.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	runs := make([]Run, len(b)/32)
	for i := range runs {
		q := b[32*i:]
		runs[i] = Run{
			int64(binary.LittleEndian.Uint64(q)), int64(binary.LittleEndian.Uint64(q[8:])),
			int64(binary.LittleEndian.Uint64(q[16:])), int64(binary.LittleEndian.Uint64(q[24:])),
		}
	}
	return runs, nil
}

// EncodeRuns is the runs_input form of runs.
func EncodeRuns(runs []Run) []byte {
	b := make([]byte, 0, 32*len(runs))
	for _, r := range runs {
		for _, v := range [4]int64{r.Block, r.Input, r.InputBlock, r.Count} {
			b = binary.LittleEndian.AppendUint64(b, uint64(v))
		}
	}
	return b
}
