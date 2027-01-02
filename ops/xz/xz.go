// Package xz is the xz@1 op: an .xz file, its blocks compressed as a release of liblzma does
// (go-lzma here). inputs: [plain] or [plain, index]; params: {"streams"}: for each its check, the
// encoder of its blocks with the release (50805 for 5.8.5), the blocks' sizes and headers, and the
// zeros after it.
//
// The index (Compress) has the encoder's state at points of the blocks, for a build to compress the
// stretches between at once. It changes nothing else: a build without one, or with one that cannot
// be used, writes the same.
package xz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"

	"github.com/W-Floyd/go-lzma/lzma"
	"github.com/W-Floyd/go-lzma/xz"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "xz", Version: 1}

const (
	// MaxPlain bounds what a file holds, which a build has in memory with the file.
	MaxPlain = 512 << 20
	// maxDict bounds an encoder's memory: BT4 takes over 10 times its dictionary.
	maxDict = 256 << 20
	// maxIndex is far past any index: some 20 KB for each spacing of plain text.
	maxIndex = 64 << 20
	// spacing is how far apart an index's points are. A point costs little time and some 20 KB
	// stored, which hardly shrink.
	spacing = 8 << 20
	// maxHeader is the format's own limit on a block's header.
	maxHeader = 1024
)

type Params struct {
	Streams []Stream `json:"streams"`
}

type Stream struct {
	Check   int      `json:"check"`             // the format's number for it
	Encoder *Encoder `json:"encoder,omitempty"` // nil if no block is compressed
	Blocks  []Block  `json:"blocks,omitempty"`
	Padding int      `json:"padding,omitempty"`
}

// Encoder is liblzma's settings.
type Encoder struct {
	Release int    `json:"release"`
	LC      int    `json:"lc"`
	LP      int    `json:"lp"`
	PB      int    `json:"pb"`
	Dict    uint32 `json:"dict"`
	Mode    string `json:"mode"`   // normal or fast
	Finder  string `json:"finder"` // a key of finders
	Nice    int    `json:"nice"`
	Depth   int    `json:"depth,omitempty"` // 0 for the finder's own
}

type Block struct {
	Size    int64    `json:"size"` // of what it holds
	Header  int      `json:"header"`
	Dict    uint32   `json:"dict"` // as the header has it
	Filters []Filter `json:"filters,omitempty"`
	Sizes   bool     `json:"sizes,omitempty"`  // the header has them
	Stored  bool     `json:"stored,omitempty"` // not compressed
}

// Filter is one applied before LZMA2, by the format's number, and its start offset or distance.
type Filter struct {
	ID    int    `json:"id"`
	Start uint32 `json:"start,omitempty"`
}

var finders = map[string]lzma.Finder{"hc3": lzma.HC3, "hc4": lzma.HC4, "bt2": lzma.BT2, "bt3": lzma.BT3, "bt4": lzma.BT4}

// releases are those a recipe may name. go-lzma may take one it does not know as another, whose
// bytes would change once it does.
var releases = []int{49999, 50000, 50001, 50002, 50003, 50004, 50005, 50006, 50007, 50008, 50104,
	50200, 50201, 50202, 50203, 50204, 50205, 50206, 50207, 50208, 50209, 50210, 50211, 50212, 50213, 50305,
	50400, 50401, 50402, 50403, 50404, 50405, 50406, 50407, 50600, 50601, 50602, 50603, 50604,
	50800, 50801, 50802, 50803, 50804, 50805}

// ParamsOf are the params of the file that r makes. It refuses what no liblzma compressed.
func ParamsOf(r xz.Recipe) (Params, error) {
	var p Params
	for _, s := range r.Streams {
		out := Stream{Check: int(s.Check), Padding: s.Padding}
		if s.Encoder != nil {
			e, ok := s.Encoder.(lzma.XZ)
			for _, o := range s.Others {
				if !ok {
					e, ok = o.(lzma.XZ)
				}
			}
			if !ok {
				return p, fmt.Errorf("xz: made by %v, which xz@1 does not have", s.Encoder)
			}
			out.Encoder = &Encoder{Release: int(e.Release.OrLatest()), LC: e.Props.LC, LP: e.Props.LP, PB: e.Props.PB, Dict: e.DictSize, Mode: "normal", Nice: e.Nice, Depth: e.Depth}
			if e.Fast {
				out.Encoder.Mode = "fast"
			}
			for name, f := range finders {
				if f == e.Finder {
					out.Encoder.Finder = name
				}
			}
		}
		for _, b := range s.Blocks {
			c := Block{Size: b.Size, Header: b.HeaderSize, Dict: b.DictSize, Sizes: b.WithSizes, Stored: b.Stored}
			for _, f := range b.Filters {
				c.Filters = append(c.Filters, Filter{int(f.ID), f.Start})
			}
			out.Blocks = append(out.Blocks, c)
		}
		p.Streams = append(p.Streams, out)
	}
	_, _, err := p.recipe()
	return p, err
}

func (e Encoder) encoder() (lzma.XZ, error) {
	f, ok := finders[e.Finder]
	switch {
	case !slices.Contains(releases, e.Release):
		return lzma.XZ{}, fmt.Errorf("release %d", e.Release)
	case !ok:
		return lzma.XZ{}, fmt.Errorf("finder %q", e.Finder)
	case e.Mode != "normal" && e.Mode != "fast":
		return lzma.XZ{}, fmt.Errorf("mode %q", e.Mode)
	case e.LC < 0 || e.LP < 0 || e.LC+e.LP > 4 || e.PB < 0 || e.PB > 4:
		return lzma.XZ{}, fmt.Errorf("lc %d, lp %d, pb %d", e.LC, e.LP, e.PB)
	case e.Dict < 4<<10 || e.Dict > maxDict:
		return lzma.XZ{}, fmt.Errorf("a dictionary of %d bytes", e.Dict)
	case e.Nice < 2 || e.Nice > 273 || e.Depth < 0 || e.Depth > 1<<20:
		return lzma.XZ{}, fmt.Errorf("nice length %d, depth %d", e.Nice, e.Depth)
	}
	return lzma.XZ{Release: lzma.XZRelease(e.Release), Props: lzma.Props{LC: e.LC, LP: e.LP, PB: e.PB}, DictSize: e.Dict, Fast: e.Mode == "fast", Finder: f, Nice: e.Nice, Depth: e.Depth}, nil
}

// recipe is go-lzma's, and how much the file holds.
func (p Params) recipe() (r xz.Recipe, plain int64, err error) {
	if len(p.Streams) == 0 {
		return r, 0, errors.New("no streams")
	}
	for _, s := range p.Streams {
		if s.Check < 0 || s.Check > 15 || s.Padding < 0 || s.Padding%4 != 0 || s.Padding > MaxPlain {
			return r, 0, fmt.Errorf("check %d, %d zeros", s.Check, s.Padding)
		}
		out := xz.Stream{Check: xz.Check(s.Check), Padding: s.Padding}
		if s.Encoder != nil {
			e, err := s.Encoder.encoder()
			if err != nil {
				return r, 0, err
			}
			out.Encoder = e
		}
		for _, b := range s.Blocks {
			switch {
			case b.Size < 0 || b.Size > MaxPlain-plain:
				return r, 0, fmt.Errorf("holds over %d bytes", MaxPlain)
			case b.Header < 8 || b.Header > maxHeader || b.Header%4 != 0 || len(b.Filters) > 3:
				return r, 0, fmt.Errorf("a block's header of %d bytes, %d filters", b.Header, len(b.Filters))
			case !b.Stored && s.Encoder == nil:
				return r, 0, errors.New("a compressed block, and no encoder")
			}
			plain += b.Size
			c := xz.Block{Size: b.Size, HeaderSize: b.Header, DictSize: b.Dict, WithSizes: b.Sizes, Stored: b.Stored}
			for _, f := range b.Filters {
				if f.ID < 3 || f.ID > 11 {
					return r, 0, fmt.Errorf("filter %d", f.ID)
				}
				c.Filters = append(c.Filters, xz.Filter{ID: xz.FilterID(f.ID), Start: f.Start})
			}
			out.Blocks = append(out.Blocks, c)
		}
		r.Streams = append(r.Streams, out)
	}
	return r, plain, nil
}

// Compress is the file of p that holds plain, and an index for the next build, nil if it would
// have no points.
func Compress(ctx context.Context, p Params, plain []byte) (file, index []byte, err error) {
	r, n, err := p.recipe()
	if err != nil {
		return nil, nil, err
	}
	if n != int64(len(plain)) {
		return nil, nil, fmt.Errorf("xz: %d bytes for a file of %d", len(plain), n)
	}
	if n < 2*spacing {
		file, err = r.Compress(ctx, nil, plain)
		return file, nil, err
	}
	file, splits, err := r.Split(ctx, nil, plain, spacing)
	if err != nil {
		return nil, nil, err
	}
	places := 0
	for _, s := range splits {
		if s != nil {
			places += s.Places()
		}
	}
	if index = splits.Bytes(); places == 0 || len(index) > maxIndex {
		index = nil
	}
	return file, index, nil
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Compressed again by XZ"
}

func (Op) Encodes() {}

// Estimate: 29 MB to 3.7 MB at level 6, in 2.6 s by an index, 5.4 s without.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1e6} }

func (Op) Parallel() string {
	return "Build: blocks, and stretches of them by an index, on as many cores as SetMemory allows"
}

func parse(params json.RawMessage) (xz.Recipe, int64, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return xz.Recipe{}, 0, err
	}
	return p.recipe()
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	_, plain, err := parse(params)
	switch {
	case err != nil:
		return err
	case len(inputs) != 1 && len(inputs) != 2:
		return fmt.Errorf("want inputs [plain, index], the second if there is one, got %d", len(inputs))
	case inputs[0] != plain:
		return fmt.Errorf("holds %d bytes, given %d", plain, inputs[0])
	case len(inputs) == 2 && inputs[1] > maxIndex:
		return fmt.Errorf("index is %d bytes, over %d", inputs[1], maxIndex)
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	r, _, err := parse(params)
	if err != nil {
		return err
	}
	plain, err := read(inputs[0])
	if err != nil {
		return err
	}
	var splits xz.Splits
	if len(inputs) == 2 {
		b, err := read(inputs[1])
		if err != nil {
			return err
		}
		splits, _ = xz.ParseSplits(b) // of a format go-lzma no longer reads, maybe
	}
	var file []byte
	if splits != nil {
		dict, blocks := uint32(0), 0
		for _, s := range r.Streams {
			blocks += len(s.Blocks)
			for _, b := range s.Blocks {
				dict = max(dict, b.DictSize)
			}
		}
		// The first encoder is what a build takes at least.
		n := EncoderMemory(dict, int64(len(plain)))
		more := held.UpTo(min(runtime.GOMAXPROCS(0), blocks+len(plain)/spacing)-1, n)
		if file, err = r.CompressSplit(ctx, nil, plain, splits, 1+more); err != nil {
			splits = nil
		}
		held.Release(int64(more) * n)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if splits == nil {
		if file, err = r.Compress(ctx, nil, plain); err != nil {
			return err
		}
	}
	if int64(len(file)) != size {
		return fmt.Errorf("compresses to %d bytes, want %d", len(file), size)
	}
	_, err = w.Write(file)
	return err
}

func read(in reassemble.Input) ([]byte, error) {
	r, err := in.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b := make([]byte, in.Size())
	_, err = io.ReadFull(r, b)
	return b, err
}
