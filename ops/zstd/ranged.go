package zstd

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sort"
	"strconv"
	"sync"

	"github.com/cespare/xxhash/v2"

	"github.com/W-Floyd/go-zstd/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// ID2 is zstd@2: zstd@1, its params with how long each part is that is made without those before it,
// so that a range builds only its own. inputs are zstd@1's.
var ID2 = reassemble.OpID{Name: "zstd", Version: 2}

type Params2 struct {
	Frames []Run2 `json:"frames"`
}

// Run2 is a Run, and how long its frames' parts are in the file: a job each, the first with the
// frame's header and the last without its checksum, or the whole of a frame not made by several jobs.
type Run2 struct {
	Run
	Parts []int64 `json:"parts,omitempty"`
}

// whole are zstd@1's params.
func (p Params2) whole() (out Params) {
	for _, r := range p.Frames {
		out.Frames = append(out.Frames, r.Run)
	}
	return out
}

// Params2Of are p, which make file, and how many parts that has.
func Params2Of(p Params, file []byte) (out Params2, parts int, err error) {
	for _, r := range p.Frames {
		r2 := Run2{Run: r}
		if r.Encoder == nil {
			if int64(len(file)) < r.Skip {
				return out, 0, io.ErrUnexpectedEOF
			}
			file = file[r.Skip:]
			out.Frames = append(out.Frames, r2)
			continue
		}
		e := r.Encoder.encoder()
		for _, n := range r.Sizes {
			sizes, err := e.PartSizes(file, int(n))
			if err != nil {
				return out, 0, err
			}
			total := 0
			for _, k := range sizes {
				r2.Parts = append(r2.Parts, int64(k))
				total += k
			}
			if len(sizes) > 0 && e.Checksum {
				total += 4
			} else if len(sizes) == 0 {
				if total, err = zstd.FrameSize(file); err != nil {
					return out, 0, err
				}
				r2.Parts = append(r2.Parts, int64(total))
			}
			if total > len(file) {
				return out, 0, io.ErrUnexpectedEOF
			}
			file = file[total:]
		}
		parts += len(r2.Parts)
		out.Frames = append(out.Frames, r2)
	}
	if len(file) > 0 {
		return out, 0, errors.New("zstd: more in the file than its frames")
	}
	return out, parts, nil
}

// piece is a stretch of the file, from at on: a part, a checksum or a skippable frame.
type piece struct {
	at, size int64
	enc      *Encoder // nil if skippable
	frame    int64    // where what the frame holds is in the input, or a skippable one itself
	n        int64    // how much it holds
	part     int      // wholeFrame, or the checksum
	zstd.Part
}

const (
	wholeFrame = -1
	checksum   = -2
)

// pieces are all of the file, in order.
func (p Params2) pieces(size int64) ([]piece, error) {
	var out []piece
	var at, plain, skipped int64
	add := func(c piece) error {
		if c.size <= 0 || c.size > size-at {
			return fmt.Errorf("a part of %d bytes at %d of %d", c.size, at, size)
		}
		c.at = at
		at += c.size
		out = append(out, c)
		return nil
	}
	for _, r := range p.Frames {
		if r.Encoder == nil {
			if len(r.Parts) > 0 {
				return nil, errors.New("a skippable frame in parts")
			}
			if err := add(piece{size: r.Skip, frame: skipped}); err != nil {
				return nil, err
			}
			skipped += r.Skip
			continue
		}
		e, left := r.Encoder.encoder(), r.Parts
		for _, n := range r.Sizes {
			parts, err := e.Parts(int(n))
			if err != nil {
				return nil, err
			}
			if len(left) < max(1, len(parts)) {
				return nil, errors.New("too few parts")
			}
			c := piece{enc: r.Encoder, frame: plain, n: n, part: wholeFrame, Part: zstd.Part{End: int(n)}}
			if len(parts) == 0 {
				c.size, left = left[0], left[1:]
				if err := add(c); err != nil {
					return nil, err
				}
			}
			for i, part := range parts {
				c.size, c.part, c.Part = left[i], i, part
				if err := add(c); err != nil {
					return nil, err
				}
			}
			left = left[len(parts):]
			if len(parts) > 0 && e.Checksum {
				c.size, c.part, c.Part = 4, checksum, zstd.Part{End: int(n)}
				if err := add(c); err != nil {
					return nil, err
				}
			}
			plain += n
		}
		if len(left) > 0 {
			return nil, errors.New("too many parts")
		}
	}
	if at != size {
		return nil, fmt.Errorf("parts of %d bytes, want %d", at, size)
	}
	return out, nil
}

// Op2 is zstd@2.
type Op2 struct{ Op }

func (Op2) ID() reassemble.OpID { return ID2 }

func (Op2) RangeCost() string {
	return "the parts the range is in, each a job of zstd's (4 windows, so 32 MiB of what it holds at level 19) or a frame; they are kept"
}

func (Op2) Parallel() string {
	return Op{}.Parallel() + "; BuildRange: its parts, likewise"
}

func (Op2) Check(params json.RawMessage, inputs []int64, size int64) error {
	var p Params2
	if err := json.Unmarshal(params, &p); err != nil {
		return err
	}
	if err := p.whole().checkInputs(inputs); err != nil {
		return err
	}
	_, err := p.pieces(size)
	return err
}

func (Op2) Holds(params json.RawMessage, inputs []int64) int64 {
	var p Params2
	if json.Unmarshal(params, &p) != nil || len(inputs) == 0 {
		return 0
	}
	return p.whole().holds(inputs)
}

func (Op2) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	var p Params2
	if err := json.Unmarshal(params, &p); err != nil {
		return err
	}
	return p.whole().build(ctx, inputs, size, w)
}

func (Op2) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	if n == 0 {
		return nil
	}
	var p Params2
	if err := json.Unmarshal(params, &p); err != nil {
		return err
	}
	ps, err := p.pieces(size)
	if err != nil {
		return err
	}
	first := sort.Search(len(ps), func(i int) bool { return ps[i].at+ps[i].size > off })
	last := sort.Search(len(ps), func(i int) bool { return ps[i].at >= off+n })
	all := ps[first:last]
	var each int64
	for _, c := range all {
		if c.enc != nil && c.part != checksum {
			one, _ := c.enc.encoder().Memory(int(c.n))
			each = max(each, one+int64(c.End-c.From))
		}
	}
	// The first is what a build takes at least.
	more := 0
	if each > 0 {
		more = held.UpTo(min(runtime.GOMAXPROCS(0), len(all))-1, each)
		defer held.Release(int64(more) * each)
	}
	cache, _ := reassemble.CacheOf(env)
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	type result struct {
		b   []byte
		err error
	}
	made := make([]chan result, len(all))
	for i, c := range all {
		for j := i; j < len(all) && j <= i+more; j++ {
			if made[j] == nil {
				made[j] = make(chan result, 1)
				wg.Go(func() {
					b, err := all[j].make(ctx, cache, first+j, inputs)
					made[j] <- result{b, err}
				})
			}
		}
		r := <-made[i]
		if r.err != nil {
			return r.err
		}
		if int64(len(r.b)) != c.size {
			return fmt.Errorf("zstd: a part of %d bytes, want %d", len(r.b), c.size)
		}
		if _, err := w.Write(r.b[max(0, off-c.at):min(c.size, off+n-c.at)]); err != nil {
			return err
		}
	}
	return nil
}

// flight is a part in the cache, made or being made.
type flight struct {
	done chan struct{}
	b    []byte
	err  error
}

var flights sync.Mutex // held to look for one and put one if there is none

// make gives the piece, the i'th. One that takes compressing is kept in cache, and made once for all
// who ask meanwhile: windows of a delta's base ask for the same one together.
func (c piece) make(ctx context.Context, cache reassemble.Cache, i int, inputs []reassemble.Input) ([]byte, error) {
	if cache == nil || c.enc == nil {
		return c.compress(ctx, inputs)
	}
	key := "part/" + strconv.Itoa(i)
	for failed := (*flight)(nil); ; {
		flights.Lock()
		v, ok := cache.Get(key)
		if f, _ := v.(*flight); ok && f != failed {
			flights.Unlock()
			select {
			case <-f.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if f.err == nil {
				return f.b, nil
			}
			failed = f // whoever made it was stopped, maybe
			continue
		}
		f := &flight{done: make(chan struct{}), err: errors.New("zstd: not made")} // if it panics
		cache.Put(key, f, c.size)
		flights.Unlock()
		defer close(f.done)
		f.b, f.err = c.compress(ctx, inputs)
		return f.b, f.err
	}
}

func (c piece) compress(ctx context.Context, inputs []reassemble.Input) ([]byte, error) {
	if c.enc == nil {
		return readRange(inputs[1], c.frame, c.size)
	}
	if c.part == checksum {
		r, err := inputs[0].OpenRange(c.frame, c.n)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		h := xxhash.New()
		if n, err := io.Copy(h, r); err != nil {
			return nil, err
		} else if n != c.n {
			return nil, io.ErrUnexpectedEOF
		}
		return binary.LittleEndian.AppendUint32(nil, uint32(h.Sum64())), nil
	}
	src, err := readRange(inputs[0], c.frame+int64(c.From), int64(c.End-c.From))
	if err != nil {
		return nil, err
	}
	if c.part == wholeFrame {
		return c.enc.encoder().Compress(ctx, nil, src)
	}
	return c.enc.encoder().CompressPart(ctx, src, int(c.n), c.part)
}

func readRange(in reassemble.Input, off, n int64) ([]byte, error) {
	r, err := in.OpenRange(off, n)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b := make([]byte, n)
	_, err = io.ReadFull(r, b)
	return b, err
}
