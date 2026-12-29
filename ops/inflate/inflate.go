// Package inflate is the inflate@1 op, the unpack direction: the raw deflate stream at a
// range of its input, decompressed. inputs: [source] or [source, index]; params:
// {"offset": n, "length": n}. Bytes after the stream's final block, within the range, are
// ignored.
//
// The deflate format fixes what a stream decodes to, so any correct decoder gives the same
// output: this version needs no pinned implementation. The index, a GZIDX v1 file (as
// rapidgzip writes it, windows sparse) that Decode writes, only lets a range be decoded
// from the point before it; Build ignores it.
package inflate

import (
	"bufio"
	"compress/flate"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"

	rgz "github.com/W-Floyd/go-rapidgzip"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "inflate", Version: 1}

// Spacing is the plain text between the points Decode indexes: a range read decodes from
// the point before it, ~10 ms for 4 MiB, and each point costs a 32 KiB window.
var Spacing = 4 << 20

type Params struct {
	Offset int64 `json:"offset"`
	Length int64 `json:"length"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Decompressed from the compressed file kept"
}

func (Op) RangeCost() string {
	return "from the index point before it (4 MiB apart, ~10 ms), segments cached; without an index, from the start"
}

func (Op) Parallel() string           { return "Decode: go-rapidgzip workers" }
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 300e6} }

func parse(params json.RawMessage, inputs []int64) (Params, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, err
	}
	if len(inputs) != 1 && len(inputs) != 2 {
		return p, fmt.Errorf("want a source and maybe an index, got %d inputs", len(inputs))
	}
	if p.Offset < 0 || p.Length < 0 || p.Offset > inputs[0] || p.Length > inputs[0]-p.Offset {
		return p, fmt.Errorf("[%d, +%d) is outside the %d-byte input", p.Offset, p.Length, inputs[0])
	}
	return p, nil
}

func sizes(inputs []reassemble.Input) []int64 {
	s := make([]int64, len(inputs))
	for i, in := range inputs {
		s[i] = in.Size()
	}
	return s
}

func (Op) Check(params json.RawMessage, inputs []int64, _ int64) error {
	_, err := parse(params, inputs)
	return err
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := parse(params, sizes(inputs))
	if err != nil {
		return err
	}
	var src io.Reader
	if inputs[0].Stored() {
		ra, err := inputs[0].ReaderAt()
		if err != nil {
			return err
		}
		src = io.NewSectionReader(ra, p.Offset, p.Length)
	} else {
		r, err := inputs[0].Open()
		if err != nil {
			return err
		}
		defer r.Close()
		if _, err := io.CopyN(io.Discard, r, p.Offset); err != nil {
			return err
		}
		src = io.LimitReader(r, p.Length)
	}
	fr := flate.NewReader(bufio.NewReaderSize(src, 1<<16))
	defer fr.Close()
	n, err := io.Copy(w, io.LimitReader(fr, size+1))
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("inflated %d bytes, want %d", n, size)
	}
	return nil
}

// Decode inflates the source on several cores, indexing it as it goes: the index is aux,
// none for a stream of one point.
func (Op) Decode(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, w io.Writer) ([]byte, error) {
	if len(inputs) != 1 {
		return nil, fmt.Errorf("decode takes the source alone, got %d inputs", len(inputs))
	}
	p, err := parse(params, sizes(inputs))
	if err != nil {
		return nil, err
	}
	ra, err := inputs[0].ReaderAt()
	if err != nil {
		return nil, err
	}
	// Sparse windows, the bytes a decode from each point reads: computed from the stream
	// alone, so the index is the same however the decode is split.
	rd, err := rgz.NewRawReaderAt(io.NewSectionReader(ra, p.Offset, p.Length), p.Length,
		rgz.WithKeepIndex(true), rgz.WithIndexSpacing(Spacing), rgz.WithSparseWindows(true))
	if err != nil {
		return nil, err
	}
	defer rd.Close()
	if _, err := io.Copy(w, ctxReader{ctx, rd}); err != nil {
		return nil, err
	}
	ix, err := rd.Index()
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(ix.Points, func(pt rgz.Point) bool { return pt.UncmpOffset > 0 && pt.UncmpOffset < ix.UncompressedSize }) {
		return nil, nil // nothing to start a range from but the start
	}
	return ix.Bytes()
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// BuildRange decodes the segments between index points that the range covers, kept in the
// archive's cache for later ranges. Without an index it decodes from the start.
func (o Op) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	p, err := parse(params, sizes(inputs))
	if err != nil {
		return err
	}
	if len(inputs) == 1 {
		err := o.Build(ctx, env, params, inputs, size, &clip{w: w, skip: off, n: n})
		if errors.Is(err, errClipped) {
			return nil
		}
		return err
	}
	cache, _ := reassemble.CacheOf(env)
	ira, err := inputs[1].ReaderAt()
	if err != nil {
		return err
	}
	lz, err := cachedIndex(cache, ira, inputs[1].Size(), p.Length, size)
	if err != nil || n == 0 {
		return err
	}
	ra, err := inputs[0].ReaderAt()
	if err != nil {
		return err
	}
	src := io.NewSectionReader(ra, p.Offset, p.Length)
	pts := lz.Points
	i := sort.Search(len(pts), func(i int) bool { return pts[i].UncmpOffset > off }) - 1
	for at := off; at < off+n; i++ {
		seg, err := segment(ctx, cache, lz, i, src, size)
		if err != nil {
			return err
		}
		start := pts[i].UncmpOffset
		hi := min(int64(len(seg)), off+n-start)
		if hi <= at-start {
			return fmt.Errorf("inflate: point %d gives no bytes at %d", i, at)
		}
		if _, err := w.Write(seg[at-start : hi]); err != nil {
			return err
		}
		at = start + hi
	}
	return nil
}

// segment is the plain text from point i to the next, or to the end.
func segment(ctx context.Context, cache reassemble.Cache, lz *rgz.LazyIndex, i int, src *io.SectionReader, size int64) ([]byte, error) {
	key := "seg/" + strconv.Itoa(i)
	if cache != nil {
		if v, ok := cache.Get(key); ok {
			return v.([]byte), nil
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	start, end := lz.Points[i].UncmpOffset, size
	if i+1 < len(lz.Points) {
		end = lz.Points[i+1].UncmpOffset
	}
	sub, err := lz.Slice(i, i+1)
	if err != nil {
		return nil, err
	}
	rd, err := rgz.NewRawReaderAt(src, src.Size(), rgz.WithIndex(sub), rgz.WithWorkers(1))
	if err != nil {
		return nil, err
	}
	defer rd.Close()
	seg := make([]byte, end-start)
	if k, err := rd.ReadAt(seg, start); k != len(seg) {
		return nil, fmt.Errorf("inflate: point %d: decoded %d of %d bytes: %v", i, k, len(seg), err)
	}
	if cache != nil {
		cache.Put(key, seg, int64(len(seg)))
	}
	return seg, nil
}

// cachedIndex opens the index at ra, checked against the stream's compressed length and
// plain size: its header and points, kept; its windows are read from ra as needed.
func cachedIndex(cache reassemble.Cache, ra io.ReaderAt, isize, length, size int64) (*rgz.LazyIndex, error) {
	if cache != nil {
		if v, ok := cache.Get("index"); ok {
			return v.(*rgz.LazyIndex).At(ra), nil
		}
	}
	lz, err := rgz.OpenIndex(ra, isize)
	if err != nil {
		return nil, fmt.Errorf("inflate: index: %w", err)
	}
	switch {
	case lz.CompressedSize != length || lz.UncompressedSize != size:
		return nil, fmt.Errorf("inflate: index: for %d bytes inflating to %d, not %d to %d", lz.CompressedSize, lz.UncompressedSize, length, size)
	case len(lz.Points) == 0 || lz.Points[0].UncmpOffset != 0:
		return nil, errors.New("inflate: index: no point at the start")
	}
	if cache != nil {
		cache.Put("index", lz, int64(len(lz.Points))*64+256)
	}
	return lz, nil
}

var errClipped = errors.New("inflate: range written")

// clip passes on n bytes of what is written to it after the first skip, then stops the
// build with errClipped.
type clip struct {
	w       io.Writer
	skip, n int64
}

func (v *clip) Write(p []byte) (int, error) {
	k := len(p)
	if v.skip >= int64(len(p)) {
		v.skip -= int64(len(p))
		return k, nil
	}
	p = p[v.skip:]
	v.skip = 0
	if int64(len(p)) > v.n {
		p = p[:v.n]
	}
	if _, err := v.w.Write(p); err != nil {
		return 0, err
	}
	v.n -= int64(len(p))
	if v.n == 0 {
		return k, errClipped
	}
	return k, nil
}
