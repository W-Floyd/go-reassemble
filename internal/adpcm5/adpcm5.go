// Package adpcm5 is a variant of IMA ADPCM of 5 bits a sample: a sign and 4 bits of
// magnitude, where IMA has 3. It is coded in frames of 128 samples in 83 bytes: the step
// index (1 byte) and predictor (int16 LE) the frame starts from, then for each 8 samples a
// byte of signs, the first sample's lowest, and 4 of magnitudes, the first sample's highest.
// The predictor has 14 bits; a sample is 4 times it.
//
// What is stored apart from the samples (ops/adpcm5, ops/adpcm5wav) is by groups of frames,
// each with the state it starts from, so that each is coded on its own.
package adpcm5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
)

const (
	FrameSamples = 128
	FrameLen     = 83
	headLen      = 3
	lo, hi       = -8192, 8191

	// A group is this many frames: 1 MiB of samples.
	GroupFrames  = 4096
	GroupSamples = GroupFrames * FrameSamples
	GroupPCM     = 2 * GroupSamples
	GroupCoded   = GroupFrames * FrameLen
)

var steps = [89]int32{
	7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66, 73, 80, 88, 97, 107, 118, 130, 143,
	157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552,
	1707, 1878, 2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487,
	12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
}

var moves = [16]int32{-1, -1, -1, -1, -1, -1, -1, -1, 2, 4, 6, 8, 10, 12, 13, 18}

// deltas is how far each magnitude moves the predictor, by step index. Each shift truncates
// on its own, as in the decoder this is from.
var deltas = func() (d [89][16]int32) {
	for i, s := range steps {
		for m := range int32(16) {
			bit := func(b int32, v int32) int32 {
				if m&b != 0 {
					return v
				}
				return 0
			}
			switch {
			case m < 8:
				d[i][m] = s>>4 + bit(4, s>>1) + bit(2, s>>2) + bit(1, s>>3)
			case m < 12:
				d[i][m] = s + s>>3 + bit(2, s>>1) + bit(1, s>>2)
			default:
				d[i][m] = 2*s + s>>2 + bit(2, s) + bit(1, s>>1)
			}
		}
	}
	return d
}()

// State is what decoding carries from one sample to the next.
type State struct{ Index, Pred int32 }

func clampIndex(i int32) int32 { return min(max(i, 0), int32(len(steps)-1)) }

// Next is the state after code, its sign above its magnitude.
func (s State) Next(code byte) State {
	d := deltas[s.Index][code&15]
	if code&16 != 0 {
		d = -d
	}
	return State{clampIndex(s.Index + moves[code&15]), min(max(s.Pred+d, lo), hi)}
}

// Code is the code that takes the predictor to pred: of several, as a clipped or silent
// sample has, that of the largest magnitude, and of its two the positive, as the encoder
// chose all but one time in 40 million.
func (s State) Code(pred int32) (code byte, ok bool) {
	d := &deltas[s.Index]
	for m := len(d) - 1; m >= 0; m-- {
		if min(max(s.Pred+d[m], lo), hi) == pred {
			return byte(m), true
		}
		if min(max(s.Pred-d[m], lo), hi) == pred {
			return byte(m) | 16, true
		}
	}
	return 0, false
}

func sample(pcm []byte, n int) (int32, error) {
	v := int32(int16(binary.LittleEndian.Uint16(pcm[2*n:])))
	if v&3 != 0 {
		return 0, fmt.Errorf("adpcm5: sample %d is %d, not a multiple of 4", n, v)
	}
	return v >> 2, nil
}

func putSample(pcm []byte, n int, pred int32) {
	binary.LittleEndian.PutUint16(pcm[2*n:], uint16(pred<<2))
}

func putHead(b []byte, s State) {
	b[0] = byte(s.Index)
	binary.LittleEndian.PutUint16(b[1:], uint16(s.Pred))
}

// head reads a state as a decoder does, whatever its index byte.
func head(b []byte) State {
	return State{clampIndex(int32(int8(b[0]))), int32(int16(binary.LittleEndian.Uint16(b[1:])))}
}

// A Note is what a group has at a frame or sample that is not as the rest foretells.
type Note struct {
	At   int // from the group's start
	Data [headLen]byte
}

// Group is the notes of a group, in order.
type Group struct {
	Start [headLen]byte
	Heads []Note // Encode: a frame's head, where it is not the state the last left. Decode: see DecodeCodes.
	Codes []Note // Encode: a sample's code, where it is not State.Code's. 1 byte of Data.
}

// Unpack decodes a group of frames to samples, and gives the notes Pack needs to put them back.
func Unpack(pcm, coded []byte) (g Group) {
	var s State
	copy(g.Start[:], coded)
	for f := 0; f*FrameLen < len(coded); f++ {
		b := coded[f*FrameLen:][:FrameLen]
		var want [headLen]byte
		putHead(want[:], s)
		if got := [headLen]byte(b); f > 0 && got != want {
			g.Heads = append(g.Heads, Note{f, got})
		}
		s = head(b)
		for j := range FrameSamples {
			five := b[headLen+j/8*5:]
			code := five[0] >> (j % 8) & 1 << 4
			code |= five[1+j%8/2] >> (4 - j%2*4) & 15
			next := s.Next(code)
			if c, _ := s.Code(next.Pred); c != code {
				g.Codes = append(g.Codes, Note{f*FrameSamples + j, [headLen]byte{code}})
			}
			putSample(pcm, f*FrameSamples+j, next.Pred)
			s = next
		}
	}
	return g
}

// Pack encodes a group of samples to frames.
func Pack(coded, pcm []byte, g Group) error {
	s := head(g.Start[:])
	heads, codes := g.Heads, g.Codes
	for f := 0; f*FrameLen < len(coded); f++ {
		b := coded[f*FrameLen:][:FrameLen]
		clear(b)
		putHead(b, s)
		if f == 0 {
			copy(b, g.Start[:])
		} else if len(heads) > 0 && heads[0].At == f {
			copy(b, heads[0].Data[:])
			s, heads = head(b), heads[1:]
		}
		for j := range FrameSamples {
			n := f*FrameSamples + j
			pred, err := sample(pcm, n)
			if err != nil {
				return err
			}
			var code byte
			ok := true
			if len(codes) > 0 && codes[0].At == n {
				code, codes = codes[0].Data[0]&31, codes[1:]
			} else if code, ok = s.Code(pred); !ok {
				return fmt.Errorf("adpcm5: no code for sample %d of a group", n)
			}
			five := b[headLen+j/8*5:]
			five[0] |= code >> 4 << (j % 8)
			five[1+j%8/2] |= code & 15 << (4 - j%2*4)
			s = s.Next(code)
		}
	}
	return nil
}

// FromCodes decodes a group of codes, a byte each, to samples. At a sample of g.Heads the state
// is its Data instead, the sample its predictor.
func FromCodes(pcm, codes []byte, g Group) {
	s, heads := head(g.Start[:]), g.Heads
	for n, c := range codes {
		if len(heads) > 0 && heads[0].At == n {
			s, heads = head(heads[0].Data[:]), heads[1:]
		} else {
			s = s.Next(c)
		}
		putSample(pcm, n, s.Pred)
	}
}

// ToCodes finds the codes of a group of samples, from state s, and the state after them, or
// stops with an error past limit samples that no code gives.
func ToCodes(codes, pcm []byte, s State, limit int) (Group, State, error) {
	var g Group
	putHead(g.Start[:], s)
	for n := range codes {
		pred, err := sample(pcm, n)
		if err != nil {
			return g, s, err
		}
		c, ok := s.Code(pred)
		if ok {
			codes[n], s = c, s.Next(c)
			continue
		}
		if len(g.Heads) == limit {
			return g, s, errors.New("adpcm5: too many samples no code gives")
		}
		codes[n] = 0
		s = resync(pcm[2*n:], pred)
		note := Note{At: n}
		putHead(note.Data[:], s)
		g.Heads = append(g.Heads, note)
	}
	return g, s, nil
}

// resync is the state at pcm's first sample, pred, from which codes give the most of a
// frame's length of those after it.
func resync(pcm []byte, pred int32) State {
	best, most := State{0, pred}, -1
	for i := range steps {
		s, n := State{int32(i), pred}, 0
		for ; n < FrameSamples && 2*(n+1) < len(pcm); n++ {
			p, err := sample(pcm, n+1)
			if err != nil {
				break
			}
			c, ok := s.Code(p)
			if !ok {
				break
			}
			s = s.Next(c)
		}
		if n > most {
			best, most = State{int32(i), pred}, n
		}
	}
	return best
}

// Append writes gs: every Start; then for each group, its Heads and its Codes, each as a count
// and, a note at a time, how far past the last it is and its Data. Numbers are uvarints.
func Append(b []byte, gs []Group) []byte {
	for _, g := range gs {
		b = append(b, g.Start[:]...)
	}
	for _, g := range gs {
		for k, notes := range [][]Note{g.Heads, g.Codes} {
			b = binary.AppendUvarint(b, uint64(len(notes)))
			last := 0
			for _, n := range notes {
				b = binary.AppendUvarint(b, uint64(n.At-last))
				b = append(b, n.Data[:noteLen(k)]...)
				last = n.At
			}
		}
	}
	return b
}

func noteLen(k int) int { return [2]int{headLen, 1}[k] }

// Parse reads what Append wrote of n groups.
func Parse(b []byte, n int64) ([]Group, error) {
	bad := errors.New("adpcm5: notes cut short or malformed")
	if n < 0 || n > int64(len(b))/headLen {
		return nil, bad
	}
	gs := make([]Group, n)
	for i := range gs {
		gs[i].Start = [headLen]byte(b)
		b = b[headLen:]
	}
	num := func(limit uint64) (int, bool) {
		v, k := binary.Uvarint(b)
		if k <= 0 || v > limit {
			return 0, false
		}
		b = b[k:]
		return int(v), true
	}
	for i := range gs {
		for k, to := range []*[]Note{&gs[i].Heads, &gs[i].Codes} {
			count, ok := num(uint64(len(b)))
			if !ok {
				return nil, bad
			}
			at := 0
			for j := range count {
				gap, ok := num(GroupSamples)
				if at += gap; !ok || j > 0 && gap == 0 || at >= GroupSamples || len(b) < noteLen(k) {
					return nil, bad
				}
				note := Note{At: at}
				b = b[copy(note.Data[:noteLen(k)], b):]
				*to = append(*to, note)
			}
		}
	}
	if len(b) != 0 {
		return nil, bad
	}
	return gs, nil
}

// Groups is how many groups n bytes are, of size bytes each but the last.
func Groups(n, size int64) int64 { return (n + size - 1) / size }

// Coder turns groups of In bytes into groups of Out, the last of each maybe shorter.
type Coder struct {
	In, Out         int64 // of a group
	InSize, OutSize int64 // of them all
	Open            func(off, n int64) (io.ReadCloser, error)
	// Group is called for several groups at once.
	Group func(g int64, out, in []byte) error
}

// Write writes [off, off+n) of the output to w, its groups coded on every core.
func (c Coder) Write(ctx context.Context, off, n int64, w io.Writer) error {
	end := min(off+n, c.OutSize)
	if off >= end {
		return nil
	}
	first, last := off/c.Out, (end-1)/c.Out
	r, err := c.Open(first*c.In, min((last+1)*c.In, c.InSize)-first*c.In)
	if err != nil {
		return err
	}
	defer r.Close()
	workers := min(int64(runtime.GOMAXPROCS(0)), last-first+1)
	in, out := make([]byte, workers*c.In), make([]byte, workers*c.Out)
	errs := make([]error, workers)
	for g := first; g <= last; g += workers {
		if err := ctx.Err(); err != nil {
			return err
		}
		k := min(workers, last-g+1)
		src := in[:min((g+k)*c.In, c.InSize)-g*c.In]
		dst := out[:min((g+k)*c.Out, c.OutSize)-g*c.Out]
		if _, err := io.ReadFull(r, src); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
		var wg sync.WaitGroup
		for i := range k {
			wg.Go(func() {
				errs[i] = c.Group(g+i, dst[i*c.Out:min((i+1)*c.Out, int64(len(dst)))], src[i*c.In:min((i+1)*c.In, int64(len(src)))])
			})
		}
		wg.Wait()
		if err := errors.Join(errs[:k]...); err != nil {
			return err
		}
		at := g * c.Out
		if _, err := w.Write(dst[max(off-at, 0):min(end-at, int64(len(dst)))]); err != nil {
			return err
		}
	}
	return nil
}

// WAVHeaderLen is how long WAVHeader is.
const WAVHeaderLen = 44

// WAVHeader is the header of a WAV file of n bytes of samples, 16-bit and mono.
func WAVHeader(rate uint32, n int64) []byte {
	le := binary.LittleEndian
	b := append(make([]byte, 0, WAVHeaderLen), "RIFF"...)
	b = le.AppendUint32(b, uint32(n+WAVHeaderLen-8))
	b = append(b, "WAVEfmt "...)
	b = le.AppendUint32(b, 16)
	b = le.AppendUint16(b, 1) // PCM
	b = le.AppendUint16(b, 1)
	b = le.AppendUint32(b, rate)
	b = le.AppendUint32(b, 2*rate)
	b = le.AppendUint16(b, 2)
	b = le.AppendUint16(b, 16)
	b = append(b, "data"...)
	return le.AppendUint32(b, uint32(n))
}

// MaxPCM is the most samples' bytes WAVHeader's sizes hold.
const MaxPCM = 1<<32 - 1 - WAVHeaderLen
