package preflate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// ID2 is preflate@2: preflate@1 with the stream's frame index (Index) as a third input, so
// that a range of the stream is rebuilt from the frames that own it. inputs: [plain,
// corrections, index]; params: {}. It builds the same bytes as preflate@1 from the same
// plain text and corrections, with preflate-rs at the same pin.
var ID2 = reassemble.OpID{Name: "preflate", Version: 2}

type Op2 struct{}

func (Op2) ID() reassemble.OpID { return ID2 }

func (Op2) Estimate() reassemble.Speed { return Op{}.Estimate() }

// maxIndex bounds the index input: a few bytes a frame, and a frame per chunk of plain text.
const maxIndex = 64 << 20

func (Op2) Check(params json.RawMessage, inputs []int64, size int64) error {
	if string(params) != "{}" {
		return fmt.Errorf("want no params")
	}
	if len(inputs) != 3 {
		return fmt.Errorf("want inputs [plain, corrections, index], got %d", len(inputs))
	}
	if inputs[0] > MaxPlain(size) {
		return fmt.Errorf("plain content is %d bytes, over %d", inputs[0], MaxPlain(size))
	}
	if inputs[2] > maxIndex {
		return fmt.Errorf("index is %d bytes, over %d", inputs[2], maxIndex)
	}
	return nil
}

func (Op2) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	if _, err := readIndex(inputs[2], size); err != nil {
		return err
	}
	return Op{}.Build(ctx, env, params, inputs[:2], size, w)
}

// BuildRange rebuilds the frames owning [off, off+n), from the one owning off resumed after
// the 32 KiB of plain text before it; a stream that is not position-determined is rebuilt
// from its start, still only through the last frame the range needs.
func (Op2) BuildRange(ctx context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	x, err := readIndex(inputs[2], size)
	if err != nil || n == 0 {
		return err
	}
	fs := x.Frames
	owner := func(b int64) int { return sort.Search(len(fs), func(i int) bool { return fs[i].Byte > b }) - 1 }
	k, m := owner(off), owner(off+n-1)
	if !x.Resumable {
		k = 0
	}
	plainEnd, corrEnd := inputs[0].Size(), inputs[1].Size()
	if m+1 < len(fs) {
		plainEnd, corrEnd = fs[m+1].Plain, fs[m+1].Corr
	}
	f := fs[k]
	if plainEnd > inputs[0].Size() || corrEnd > inputs[1].Size() || f.Plain > plainEnd || f.Corr > corrEnd {
		return fmt.Errorf("frame index reaches past its inputs")
	}
	first, err := readFirstRecord(inputs[1], fs)
	if err != nil {
		return err
	}
	var lead []byte
	if f.Plain > 0 {
		from := max(0, f.Plain-dictionary)
		if lead, err = readRange(inputs[0], from, f.Plain-from); err != nil {
			return err
		}
	}
	plain, err := inputs[0].OpenRange(f.Plain, plainEnd-f.Plain)
	if err != nil {
		return err
	}
	defer plain.Close()
	corr, err := inputs[1].OpenRange(f.Corr, corrEnd-f.Corr)
	if err != nil {
		return err
	}
	defer corr.Close()
	win := &window{w: w, skip: off - f.Byte, n: n}
	if _, err := RebuildFrom(first, lead, f, plain, corr, win); err != nil {
		return err
	}
	if win.n != 0 {
		return fmt.Errorf("rebuilt %d bytes short of [%d, +%d)", win.n, off, n)
	}
	return nil
}

// readIndex parses the index input of a size-byte stream.
func readIndex(in reassemble.Input, size int64) (Index, error) {
	b, err := readRange(in, 0, in.Size())
	if err != nil {
		return Index{}, err
	}
	x, err := ParseIndex(b)
	if err != nil {
		return x, err
	}
	if x.Size != size {
		return x, fmt.Errorf("frame index of a %d-byte stream, want %d", x.Size, size)
	}
	return x, nil
}

// readFirstRecord is the first frame's corrections record, which carries the stream's
// parameters.
func readFirstRecord(in reassemble.Input, fs []Frame) ([]byte, error) {
	end := in.Size()
	if len(fs) > 1 {
		end = fs[1].Corr
	}
	b, err := readRange(in, 0, end)
	if err != nil {
		return nil, err
	}
	return record(b, 0)
}

func readRange(in reassemble.Input, off, n int64) ([]byte, error) {
	r, err := in.OpenRange(off, n)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, fmt.Errorf("reading [%d, +%d): %w", off, n, err)
	}
	return b, nil
}

// window passes on n bytes of what is written to it after the first skip, and drops the
// rest: the frames a range needs go on to the end of the last one.
type window struct {
	w       io.Writer
	skip, n int64
}

func (v *window) Write(p []byte) (int, error) {
	total := len(p)
	if v.skip > 0 {
		k := min(int64(len(p)), v.skip)
		p, v.skip = p[k:], v.skip-k
	}
	if k := min(int64(len(p)), v.n); k > 0 {
		if _, err := v.w.Write(p[:k]); err != nil {
			return 0, err
		}
		v.n -= k
	}
	return total, nil
}
