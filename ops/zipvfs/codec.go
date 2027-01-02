package zipvfs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/ndsc"
	"github.com/W-Floyd/go-reassemble/internal/zlib"
)

// ID2 is zipvfs@2: @1 for the page compressors that are not zlib.
var ID2 = reassemble.OpID{Name: "zipvfs", Version: 2}

// Codec compresses a file's pages.
type Codec interface {
	NewCompressor() (Compressor, error)
}

// Compressor makes pages' images as Build does: an analyzer that compares its output with
// the images has proved Build's.
type Compressor interface {
	// Compress appends page's image to dst.
	Compress(dst, page []byte) ([]byte, error)
	// CompressEach appends the images of pages lying end to end in src, the ith ending at
	// ends[i], to dst end to end, returning where each ends: as Compress does each, in one call.
	CompressEach(dst, src []byte, ends []int64) ([]byte, []int64, error)
	Close()
}

// Zlib is @1's Codec.
type Zlib zlib.Params

func (c Zlib) NewCompressor() (Compressor, error) {
	d, err := zlib.NewDeflater(zlib.Params(c))
	if err != nil {
		return nil, err
	}
	return zlibCompressor{d}, nil
}

type zlibCompressor struct{ *zlib.Deflater }

func (c zlibCompressor) Compress(dst, page []byte) ([]byte, error) {
	return c.Deflate(context.Background(), dst, page)
}

func (c zlibCompressor) CompressEach(dst, src []byte, ends []int64) ([]byte, []int64, error) {
	return c.DeflateEach(dst, src, ends)
}

// NDSC is the Codec of files whose header names "ndsc" (internal/ndsc), which has no settings.
type NDSC struct{}

func (NDSC) NewCompressor() (Compressor, error) { return ndscCompressor{new(ndsc.Encoder)}, nil }

type ndscCompressor struct{ *ndsc.Encoder }

func (c ndscCompressor) Compress(dst, page []byte) ([]byte, error) { return c.Encode(dst, page), nil }

func (c ndscCompressor) CompressEach(dst, src []byte, ends []int64) ([]byte, []int64, error) {
	dst, outs := c.EncodeEach(dst, src, ends)
	return dst, outs, nil
}

func (ndscCompressor) Close() {}

// Params2 are @2's: the codec that makes each page's image, by the name the file's header
// gives it, and the pages it does not, ascending.
type Params2 struct {
	Codec string  `json:"codec"`
	Raw   []int64 `json:"raw,omitempty"`
	Lock  *Lock   `json:"lock,omitempty"`
}

// Op2 is zipvfs@2.
type Op2 struct{}

func (Op2) ID() reassemble.OpID { return ID2 }

// Describe implements reassemble.Describer.
func (Op2) Describe() string {
	return "Compressed databases, their pages compressed again"
}

func (Op2) Encodes() {}

func (Op2) RangeCost() string { return Op{}.RangeCost() }

func (Op2) Parallel() string { return Op{}.Parallel() }

// Estimate: ndsc on every core of a small machine.
func (Op2) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 100e6} }

func parse2(params json.RawMessage) (Codec, Params2, error) {
	var p Params2
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, p, err
	}
	if p.Codec != "ndsc" {
		return nil, p, fmt.Errorf("codec %q", p.Codec)
	}
	return NDSC{}, p, errors.Join(checkRaw(p.Raw), p.Lock.check())
}

func (Op2) Check(params json.RawMessage, inputs []int64, size int64) error {
	_, p, err := parse2(params)
	if err != nil {
		return err
	}
	return checkInputs(p.Lock, inputs, size)
}

func (Op2) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	c, p, err := parse2(params)
	if err != nil {
		return err
	}
	return build(ctx, c, p.Raw, p.Lock, inputs, size, w)
}

// BuildRange is Op's.
func (Op2) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	c, p, err := parse2(params)
	if err != nil {
		return err
	}
	return p.Lock.ranges(size, off, n, w, func(size, off, n int64) error {
		return buildRange(ctx, env, c, p.Raw, inputs, size, off, n, w)
	})
}
