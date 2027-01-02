// Package zstd is the zstd@1 op: a .zst file, its frames compressed as a release of zstd does
// (go-zstd here). inputs: [plain] or [plain, skippable], the second all of its skippable frames;
// params: {"frames"}: for each run of frames made alike the encoder, with the release (10507 for
// 1.5.7) and how it was called, and what each holds, or for a skippable one its length.
package zstd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"

	"github.com/W-Floyd/go-zstd/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/membudget"
)

var ID = reassemble.OpID{Name: "zstd", Version: 1}

// MaxPlain bounds what a file holds, which a build has in memory, and so an encoder's tables. It
// bounds the skippable frames too.
const MaxPlain = 512 << 20

// DefaultMemory is SetMemory's default.
const DefaultMemory = 8 << 30

// held bounds what searches for a file's encoder and builds' jobs past each one's first hold, by
// estimate.
var held = membudget.New(DefaultMemory)

// SetMemory sets the bytes of that, across the process. A search waits for its share. No build
// does, which could be on a build of its own input: short of memory, it runs fewer at once.
func SetMemory(n int64) { held.Resize(n) }

// Reserve waits for n bytes of SetMemory, until release. One over all of it goes alone. Who holds
// them must wait for no other object.
func Reserve(ctx context.Context, n int64) (release func(), err error) { return held.Acquire(ctx, n) }

type Params struct {
	Frames []Run `json:"frames"`
}

// Run is of frames by Encoder, or if that is nil one that is skippable.
type Run struct {
	Encoder *Encoder `json:"encoder,omitempty"`
	Sizes   []int64  `json:"sizes,omitempty"` // of what each holds
	Skip    int64    `json:"skip,omitempty"`  // with its header
}

// Encoder is zstd's settings, and how it was called. See go-zstd's Encoder for what each does.
type Encoder struct {
	Release  int  `json:"release"`
	Level    int  `json:"level"`
	Window   int  `json:"window,omitempty"` // its log; 0 for the level's own
	Long     bool `json:"long,omitempty"`
	Jobs     bool `json:"jobs,omitempty"`    // by workers, however many
	Overlap  int  `json:"overlap,omitempty"` // of jobs; 0 for the level's own
	Checksum bool `json:"checksum,omitempty"`
	Known    bool `json:"known,omitempty"`   // the size, at the start
	Hidden   bool `json:"hidden,omitempty"`  // and yet not written
	OneShot  bool `json:"oneshot,omitempty"` // given all at once
	Apart    bool `json:"apart,omitempty"`   // its end told after the last of it
}

// releases are those a recipe may name. One go-zstd comes to know must not be taken for another.
var releases = []int{10308, 10400, 10401, 10402, 10403, 10404, 10405, 10407, 10408, 10409,
	10500, 10501, 10502, 10504, 10505, 10506, 10507, 10600}

// Releases are those a recipe may name, the oldest first.
func Releases() []int { return slices.Clone(releases) }

// ParamsOf are the params of the file that r makes, and its skippable frames.
func ParamsOf(r zstd.Recipe) (p Params, skipped []byte, err error) {
	for _, f := range r.Frames {
		if f.Skippable != nil {
			p.Frames = append(p.Frames, Run{Skip: int64(len(f.Skippable))})
			skipped = append(skipped, f.Skippable...)
			continue
		}
		z := f.Encoder
		e := Encoder{Release: int(z.Release), Level: z.Level, Window: z.WindowLog, Long: z.Long, Jobs: z.Jobs, Overlap: z.OverlapLog,
			Checksum: z.Checksum, Known: z.SizeKnown, Hidden: z.HideSize, OneShot: z.OneShot, Apart: z.EndApart}
		if e.encoder() != z {
			return p, nil, fmt.Errorf("zstd: made by %v, which zstd@1 does not have", z)
		}
		if n := len(p.Frames); n == 0 || p.Frames[n-1].Encoder == nil || *p.Frames[n-1].Encoder != e {
			p.Frames = append(p.Frames, Run{Encoder: &e})
		}
		last := &p.Frames[len(p.Frames)-1]
		last.Sizes = append(last.Sizes, int64(f.Size))
	}
	_, _, err = p.check()
	return p, skipped, err
}

func (e Encoder) encoder() zstd.Encoder {
	return zstd.Encoder{Release: zstd.Release(e.Release), Level: e.Level, WindowLog: e.Window, Long: e.Long, Jobs: e.Jobs, OverlapLog: e.Overlap,
		Checksum: e.Checksum, SizeKnown: e.Known, HideSize: e.Hidden, OneShot: e.OneShot, EndApart: e.Apart}
}

func (e Encoder) check() error {
	switch {
	case !slices.Contains(releases, e.Release):
		return fmt.Errorf("release %d", e.Release)
	case e.Level < -128<<10 || e.Level == 0 || e.Level > 22:
		return fmt.Errorf("level %d", e.Level)
	case e.Window != 0 && (e.Window < 10 || e.Window > 31):
		return fmt.Errorf("a window of %d bits", e.Window)
	case e.Overlap < 0 || e.Overlap > 9:
		return fmt.Errorf("overlap %d", e.Overlap)
	}
	return nil
}

// check gives how much the file holds and has in skippable frames.
func (p Params) check() (plain, skipped int64, err error) {
	if len(p.Frames) == 0 {
		return 0, 0, errors.New("no frames")
	}
	for _, r := range p.Frames {
		if r.Encoder == nil {
			if r.Skip < 8 || r.Skip > MaxPlain-skipped || len(r.Sizes) > 0 {
				return 0, 0, fmt.Errorf("a skippable frame of %d bytes, %d sizes", r.Skip, len(r.Sizes))
			}
			skipped += r.Skip
			continue
		}
		if r.Skip != 0 || len(r.Sizes) == 0 {
			return 0, 0, errors.New("an encoder, and no frames or a skippable one")
		}
		if err := r.Encoder.check(); err != nil {
			return 0, 0, err
		}
		for _, n := range r.Sizes {
			if n < 0 || n > MaxPlain-plain {
				return 0, 0, fmt.Errorf("holds over %d bytes", MaxPlain)
			}
			plain += n
		}
	}
	return plain, skipped, nil
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Compressed again by zstd"
}

func (Op) Encodes() {}

// Estimate: 9.8 MB to 1.9 MB at level 20 in 1.3 s, 68 MB to 30 MB at 19 in 8 s, by several jobs.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1e6} }

func (Op) Parallel() string {
	return "Build: zstd's own jobs, of 1 MiB and up by the window, on as many cores as SetMemory allows"
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return err
	}
	return p.checkInputs(inputs)
}

func (p Params) checkInputs(inputs []int64) error {
	plain, skipped, err := p.check()
	if err != nil {
		return err
	}
	want := []int64{plain}
	if skipped > 0 {
		want = append(want, skipped)
	}
	if !slices.Equal(inputs, want) {
		return fmt.Errorf("want inputs [plain, skippable] of %d bytes, the second if there is any, got %d", want, inputs)
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return err
	}
	return p.build(ctx, inputs, size, w)
}

// Holds: what the file holds, and a job's tables.
func (Op) Holds(params json.RawMessage, inputs []int64) int64 {
	var p Params
	if json.Unmarshal(params, &p) != nil || len(inputs) == 0 {
		return 0
	}
	return p.holds(inputs)
}

func (p Params) holds(inputs []int64) int64 {
	var most int64
	for _, r := range p.Frames {
		if r.Encoder != nil && len(r.Sizes) > 0 {
			each, _ := r.Encoder.encoder().Memory(int(slices.Max(r.Sizes)))
			most = max(most, each)
		}
	}
	return inputs[0] + most
}

func (p Params) build(ctx context.Context, inputs []reassemble.Input, size int64, w io.Writer) error {
	plain, err := read(inputs[0])
	if err != nil {
		return err
	}
	var skipped io.ReadCloser
	if len(inputs) == 2 {
		if skipped, err = inputs[1].Open(); err != nil {
			return err
		}
		defer skipped.Close()
	}
	out := &counter{w: w}
	for _, r := range p.Frames {
		if r.Encoder == nil {
			if _, err := io.CopyN(out, skipped, r.Skip); err != nil {
				return err
			}
			continue
		}
		e := r.Encoder.encoder()
		// The first job is what a build takes at least.
		each, jobs := e.Memory(int(slices.Max(r.Sizes)))
		more := held.UpTo(min(runtime.GOMAXPROCS(0), jobs)-1, each)
		for _, n := range r.Sizes {
			if err = e.CompressTo(ctx, out, plain[:n], 1+more); err != nil {
				break
			}
			plain = plain[n:]
		}
		held.Release(int64(more) * each)
		if err != nil {
			return err
		}
	}
	if out.n != size {
		return fmt.Errorf("compresses to %d bytes, want %d", out.n, size)
	}
	return nil
}

type counter struct {
	w io.Writer
	n int64
}

func (c *counter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n += int64(n)
	return n, err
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
