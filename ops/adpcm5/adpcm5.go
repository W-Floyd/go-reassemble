// Package adpcm5 is the adpcm5@1 op: speech in 5-bit ADPCM frames (internal/adpcm5), encoded
// again from a WAV file of it. inputs: [wav, notes]; no params.
//
// wav is a 44-byte header, which is not read, and 16-bit mono samples. notes are the state
// each 4096 frames start from, each frame's head that is not the state the last frame left,
// and each code that is not the one the encoder would be expected to choose
// (internal/adpcm5.Append).
package adpcm5

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/adpcm5"
)

var ID = reassemble.OpID{Name: "adpcm5", Version: 1}

// maxNotes bounds what is read of notes to memory.
const maxNotes = 64 << 20

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string { return "Speech compressed again (ADPCM)" }

func (Op) Encodes()                   {}
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 200e6} }
func (Op) Parallel() string           { return "Build: groups of 4096 frames encoded on every core" }
func (Op) RangeCost() string          { return "the 1 MiB groups of samples the range is in, and the notes" }

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if string(params) != "{}" || len(inputs) != 2 {
		return fmt.Errorf("want no params, and inputs [wav, notes]")
	}
	if size <= 0 || size%adpcm5.FrameLen != 0 {
		return fmt.Errorf("%d bytes is not a whole number of %d-byte frames", size, adpcm5.FrameLen)
	}
	if want := adpcm5.WAVHeaderLen + size/adpcm5.FrameLen*adpcm5.FrameSamples*2; inputs[0] != want {
		return fmt.Errorf("a WAV file of %d bytes, want %d", inputs[0], want)
	}
	if inputs[1] > maxNotes {
		return fmt.Errorf("%d bytes of notes", inputs[1])
	}
	return nil
}

func (o Op) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	return o.BuildRange(ctx, env, params, inputs, size, 0, size, w)
}

func (o Op) BuildRange(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	sizes := make([]int64, len(inputs))
	for i, in := range inputs {
		sizes[i] = in.Size()
	}
	if err := o.Check(params, sizes, size); err != nil {
		return err
	}
	if off < 0 || n < 0 {
		return fmt.Errorf("adpcm5: range [%d, +%d)", off, n)
	}
	r, err := inputs[1].Open()
	if err != nil {
		return err
	}
	notes, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		return err
	}
	groups, err := adpcm5.Parse(notes, adpcm5.Groups(size, adpcm5.GroupCoded))
	if err != nil {
		return err
	}
	return adpcm5.Coder{
		In: adpcm5.GroupPCM, InSize: sizes[0] - adpcm5.WAVHeaderLen,
		Out: adpcm5.GroupCoded, OutSize: size,
		Open: func(off, n int64) (io.ReadCloser, error) {
			return inputs[0].OpenRange(adpcm5.WAVHeaderLen+off, n)
		},
		Group: func(g int64, out, in []byte) error { return adpcm5.Pack(out, in, groups[g]) },
	}.Write(ctx, off, n, w)
}
