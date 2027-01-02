// Package adpcm5 decomposes speech in 5-bit ADPCM frames, that a container says is that
// (Kind), into a WAV file of it any player plays, and that into its codes: the speech is
// encoded again from the WAV by adpcm5@1, and the WAV decoded by adpcm5-wav@1, so that of the
// two only the codes are stored. They compress better than the frames do.
package adpcm5

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/adpcm5"
	op "github.com/W-Floyd/go-reassemble/ops/adpcm5"
	"github.com/W-Floyd/go-reassemble/ops/adpcm5wav"
)

const (
	kindPrefix = "adpcm5/"
	// KindCodes is its codes, a byte each.
	KindCodes = "adpcm5-codes"

	FrameLen = adpcm5.FrameLen
)

// Kind is that of speech in frames, of rate samples a second, which they do not say.
func Kind(rate uint32) string { return kindPrefix + strconv.FormatUint(uint64(rate), 10) }

func rateOf(kind string) (uint32, bool) {
	s, ok := strings.CutPrefix(kind, kindPrefix)
	n, err := strconv.ParseUint(s, 10, 32)
	return uint32(n), ok && err == nil && n > 0
}

var (
	ID    = reassemble.OpID{Name: "adpcm5", Version: 1}
	WAVID = reassemble.OpID{Name: "adpcm5-wav", Version: 1}
)

// maxNotes is the most of its size that what is kept besides the samples may take: of
// something else, near every frame would need a note.
func maxNotes(size int64) int { return int(size/100) + 1024 }

// Analyzer takes the frames.
type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }
func (Analyzer) Parallel() string    { return "groups of 4096 frames decoded on every core" }
func (Analyzer) SniffsHintOnly()     {}

func (Analyzer) Sniff(_ []byte, size int64, hint reassemble.Hint) bool {
	_, ok := rateOf(hint.Kind)
	return ok && size > 0 && size%adpcm5.FrameLen == 0 && size/adpcm5.FrameLen <= adpcm5.MaxPCM/2/adpcm5.FrameSamples
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	rate, _ := rateOf(obj.Hint().Kind)
	if err := probe(obj, size); err != nil {
		return nil, err
	}
	pcm := size / adpcm5.FrameLen * adpcm5.FrameSamples * 2
	groups := make([]adpcm5.Group, adpcm5.Groups(size, adpcm5.GroupCoded))
	c := adpcm5.Coder{
		In: adpcm5.GroupCoded, InSize: size,
		Out: adpcm5.GroupPCM, OutSize: pcm,
		Open: func(off, n int64) (io.ReadCloser, error) {
			return io.NopCloser(io.NewSectionReader(obj, off, n)), nil
		},
		Group: func(g int64, out, in []byte) error {
			groups[g] = adpcm5.Unpack(out, in)
			return nil
		},
	}
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := pw.Write(adpcm5.WAVHeader(rate, pcm))
		if err == nil {
			err = c.Write(ctx, 0, pcm, pw)
		}
		pw.CloseWithError(err)
		done <- err
	}()
	wav, err := emit.ChildAsync(pr, reassemble.Hint{Path: obj.Hint().Path})()
	pr.CloseWithError(errors.New("adpcm5: samples no longer read"))
	if derr := <-done; err != nil {
		return nil, err
	} else if derr != nil && !errors.Is(derr, io.ErrClosedPipe) {
		return nil, derr
	}
	notes, err := emitNotes(emit, groups, maxNotes(size))
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{
		Op:     op.ID,
		Params: struct{}{},
		Inputs: []reassemble.InputSpec{wav, notes},
	}, nil
}

// probe declines, before anything is stored, what is not such frames: most of theirs start
// from the state the last left.
func probe(obj io.ReaderAt, size int64) error {
	b := make([]byte, min(size, 64*adpcm5.FrameLen))
	if _, err := obj.ReadAt(b, 0); err != nil && err != io.EOF {
		return err
	}
	frames := len(b) / adpcm5.FrameLen
	g := adpcm5.Unpack(make([]byte, frames*adpcm5.FrameSamples*2), b)
	if len(g.Heads) > frames/4 {
		return fmt.Errorf("%d of its first %d frames do not follow the last", len(g.Heads), frames)
	}
	return nil
}

func emitNotes(emit reassemble.Emitter, groups []adpcm5.Group, limit int) (reassemble.InputSpec, error) {
	b := adpcm5.Append(nil, groups)
	if len(b) > limit {
		return reassemble.InputSpec{}, fmt.Errorf("%d bytes of notes", len(b))
	}
	if len(b) <= reassemble.MaxInline {
		return emit.Data(b)
	}
	return emit.Raw(bytes.NewReader(b))
}

// WAV takes the WAV files Analyzer gives, and knows them by their samples.
type WAV struct{}

func (WAV) ID() reassemble.OpID { return WAVID }

// Role: its child is the same samples, for space.
func (WAV) Role() reassemble.Role { return reassemble.Compact }

func (WAV) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	_, err := rateOfWAV(head, size)
	return err == nil
}

// rateOfWAV is that of a WAV file of size bytes that begins with head, if its header is as
// Analyzer's are and the samples in head have codes.
func rateOfWAV(head []byte, size int64) (uint32, error) {
	pcm := size - adpcm5.WAVHeaderLen
	if len(head) < adpcm5.WAVHeaderLen || pcm <= 0 || pcm%2 != 0 || pcm > adpcm5.MaxPCM {
		return 0, errors.New("no WAV file of 16-bit samples")
	}
	rate := binary.LittleEndian.Uint32(head[24:])
	if rate == 0 || !bytes.Equal(head[:adpcm5.WAVHeaderLen], adpcm5.WAVHeader(rate, pcm)) {
		return 0, errors.New("not a WAV header as adpcm5 gives")
	}
	b := head[adpcm5.WAVHeaderLen:]
	b = b[:min(len(b)&^1, adpcm5.GroupPCM)]
	_, _, err := adpcm5.ToCodes(make([]byte, len(b)/2), b, adpcm5.State{}, 4)
	return rate, err
}

func (WAV) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	head := make([]byte, min(obj.Size(), adpcm5.WAVHeaderLen+64<<10))
	if _, err := obj.ReadAt(head, 0); err != nil && err != io.EOF {
		return nil, err
	}
	rate, err := rateOfWAV(head, obj.Size())
	if err != nil {
		return nil, err
	}
	pcm := obj.Size() - adpcm5.WAVHeaderLen
	var groups []adpcm5.Group
	limit := maxNotes(pcm)
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := func() error {
			in, out := make([]byte, adpcm5.GroupPCM), make([]byte, adpcm5.GroupSamples)
			var s adpcm5.State
			for off := int64(0); off < pcm; off += adpcm5.GroupPCM {
				if err := ctx.Err(); err != nil {
					return err
				}
				b := in[:min(pcm-off, adpcm5.GroupPCM)]
				if _, err := obj.ReadAt(b, adpcm5.WAVHeaderLen+off); err != nil && err != io.EOF {
					return err
				}
				g, next, err := adpcm5.ToCodes(out[:len(b)/2], b, s, limit)
				if err != nil {
					return err
				}
				groups, s = append(groups, g), next
				if _, err := pw.Write(out[:len(b)/2]); err != nil {
					return err
				}
			}
			return nil
		}()
		pw.CloseWithError(err)
		done <- err
	}()
	codes, err := emit.ChildAsync(pr, reassemble.Hint{Path: obj.Hint().Path, Kind: KindCodes, Synthetic: true, Data: true})()
	pr.CloseWithError(errors.New("adpcm5: codes no longer read"))
	if derr := <-done; err != nil {
		return nil, err
	} else if derr != nil && !errors.Is(derr, io.ErrClosedPipe) {
		return nil, derr
	}
	notes, err := emitNotes(emit, groups, limit)
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{
		Op:     adpcm5wav.ID,
		Params: adpcm5wav.Params{Rate: rate},
		Inputs: []reassemble.InputSpec{codes, notes},
	}, nil
}
