// Package adpcm5wav is the adpcm5-wav@1 op: a WAV file, 16-bit and mono, of speech that was
// once coded as 5-bit ADPCM (internal/adpcm5), decoded from its codes, which take under half
// the space its samples do. inputs: [codes, notes]; params:
//
//	{"rate": Hz}
//
// codes is a byte a sample: the magnitude, and the sign above it. notes are the state each
// 524288 samples start from, and each sample that no code gives with the state from it on
// (internal/adpcm5.Append).
package adpcm5wav

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/adpcm5"
)

var ID = reassemble.OpID{Name: "adpcm5-wav", Version: 1}

// maxNotes bounds what is read of notes to memory.
const maxNotes = 64 << 20

type Params struct {
	Rate uint32 `json:"rate"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string { return "Audio decoded from its ADPCM codes" }

func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1e9} }
func (Op) Parallel() string           { return "Build: groups of 524288 samples decoded on every core" }
func (Op) RangeCost() string          { return "the 512 KiB groups of codes the range is in, and the notes" }

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return err
	}
	if p.Rate == 0 || len(inputs) != 2 {
		return errors.New("want a rate, and inputs [codes, notes]")
	}
	if inputs[0] <= 0 || inputs[0] > adpcm5.MaxPCM/2 || size != adpcm5.WAVHeaderLen+2*inputs[0] {
		return fmt.Errorf("%d codes for a WAV file of %d bytes", inputs[0], size)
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
		return fmt.Errorf("adpcm5-wav: range [%d, +%d)", off, n)
	}
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return err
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
	pcm := size - adpcm5.WAVHeaderLen
	groups, err := adpcm5.Parse(notes, adpcm5.Groups(pcm, adpcm5.GroupPCM))
	if err != nil {
		return err
	}
	if h := adpcm5.WAVHeader(p.Rate, pcm); off < int64(len(h)) {
		h = h[off:min(off+n, int64(len(h)))]
		if _, err := w.Write(h); err != nil {
			return err
		}
		off, n = off+int64(len(h)), n-int64(len(h))
	}
	if n == 0 {
		return nil
	}
	return adpcm5.Coder{
		In: adpcm5.GroupSamples, InSize: sizes[0],
		Out: adpcm5.GroupPCM, OutSize: pcm,
		Open: inputs[0].OpenRange,
		Group: func(g int64, out, in []byte) error {
			adpcm5.FromCodes(out, in, groups[g])
			return nil
		},
	}.Write(ctx, off-adpcm5.WAVHeaderLen, n, w)
}
