// Package lz4 is the lz4@1 op: an LZ4 frame of independent blocks, or a legacy frame, each block
// compressed as a release of the LZ4 library does. inputs: [plain]; params: {"header", "release",
// "machine", "level"}: the frame's header as it is, in hex (a legacy frame's is its magic
// number); the release's version number (116 for r116, 10904 for v1.9.4); the machine it ran on,
// where that matters; and LZ4 HC's level, or 0 for the fast compressor.
package lz4

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"

	"github.com/W-Floyd/go-lz4/lz4"
	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/xxh32"
)

var ID = reassemble.OpID{Name: "lz4", Version: 1}

const (
	Magic       = 0x184d2204
	LegacyMagic = 0x184c2102
	// MaxHeader is the longest header: a content size, and no dictionary.
	MaxHeader = 15
	// Stored is set in the length of a block kept as it is.
	Stored = 1 << 31
	// maxLevel is the highest a release had.
	maxLevel = 17
)

// Header is what a frame's header says.
type Header struct {
	Legacy          bool // no block is stored, and nothing marks the end
	Len             int  // of the header itself
	BlockSize       int  // the most a block holds
	BlockChecksum   bool
	ContentChecksum bool
	ContentSize     int64 // -1 if not said
}

// ParseHeader reads the header at the start of b. It refuses frames whose blocks refer to
// what came before them, or to a dictionary.
func ParseHeader(b []byte) (Header, error) {
	if len(b) >= 4 && binary.LittleEndian.Uint32(b) == LegacyMagic {
		return Header{Legacy: true, Len: 4, BlockSize: 8 << 20, ContentSize: -1}, nil
	}
	h := Header{Len: 7, ContentSize: -1}
	if len(b) < h.Len || binary.LittleEndian.Uint32(b) != Magic {
		return h, errors.New("not an LZ4 frame")
	}
	flg, bd := b[4], b[5]
	switch {
	case flg>>6 != 1 || flg&2 != 0 || bd&0x8f != 0 || bd>>4 < 4:
		return h, fmt.Errorf("header % x", b[4:6])
	case flg&0x20 == 0:
		return h, errors.New("linked blocks")
	case flg&1 != 0:
		return h, errors.New("a dictionary")
	}
	h.BlockSize = 64 << 10 << (2 * (bd>>4 - 4))
	h.BlockChecksum, h.ContentChecksum = flg&0x10 != 0, flg&4 != 0
	if flg&8 != 0 {
		if h.Len += 8; len(b) < h.Len {
			return h, io.ErrUnexpectedEOF
		}
		n := binary.LittleEndian.Uint64(b[6:])
		if n >= 1<<63 {
			return h, fmt.Errorf("a content size of %d", n)
		}
		h.ContentSize = int64(n)
	}
	if byte(xxh32.Sum(b[4:h.Len-1])>>8) != b[h.Len-1] {
		return h, errors.New("bad header checksum")
	}
	return h, nil
}

type Params struct {
	Header string `json:"header"`
	Library
}

// Library is the release of the LZ4 library that compressed something, and how.
type Library struct {
	Release int    `json:"release"`
	Machine string `json:"machine,omitempty"` // a key of machines
	Level   int    `json:"level"`
}

// machines are go-lz4's under names of their own: its values may change, a recipe's cannot.
var machines = map[string]lz4.Machine{"": lz4.LittleEndian64, "le32": lz4.LittleEndian32, "arm64": lz4.ARM64, "be64": lz4.BigEndian64}

// Releases are those a recipe may name. go-lz4 takes a release it does not know as an earlier
// one, whose bytes would change once it does.
var Releases = []int{116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131,
	10703, 10704, 10705, 10800, 10801, 10802, 10803, 10900, 10901, 10902, 10903, 10904, 11000, 11100, 11101}

// Encoder is what compresses a frame's blocks.
type Encoder struct {
	v     lz4.Version
	level int
}

func (p Library) Encoder() (Encoder, error) {
	m, ok := machines[p.Machine]
	switch {
	case !slices.Contains(Releases, p.Release):
		return Encoder{}, fmt.Errorf("release %d", p.Release)
	case !ok:
		return Encoder{}, fmt.Errorf("machine %q", p.Machine)
	case p.Level < 0 || p.Level > maxLevel:
		return Encoder{}, fmt.Errorf("level %d", p.Level)
	}
	return Encoder{lz4.Version{Release: lz4.Release(p.Release), Machine: m}, p.Level}, nil
}

// Compress appends plain to dst as a block's compressed bytes.
func (e Encoder) Compress(ctx context.Context, dst, plain []byte) ([]byte, error) {
	if e.level == 0 {
		return e.v.Compress(ctx, dst, plain)
	}
	return e.v.CompressHC(ctx, dst, plain, e.level)
}

// Fills reports whether the release has a function that fills a given size.
func (e Encoder) Fills() bool {
	if e.level == 0 {
		return e.v.Release >= lz4.R129
	}
	return e.v.Release >= lz4.V1_8_0
}

// Fill appends to dst as much of the start of plain as compresses to at most size bytes, and
// returns how much that is (LZ4_compress_destSize, LZ4_compress_HC_destSize).
func (e Encoder) Fill(ctx context.Context, dst, plain []byte, size int) ([]byte, int, error) {
	if e.level == 0 {
		return e.v.CompressDestSize(ctx, dst, plain, size)
	}
	return e.v.CompressHCDestSize(ctx, dst, plain, size, e.level)
}

// AppendBlock appends plain to dst as a block of h's frame: its length, its bytes, compressed
// if that is shorter or the frame is a legacy one, and their checksum.
func (e Encoder) AppendBlock(ctx context.Context, dst, plain []byte, h Header) ([]byte, error) {
	le, at := binary.LittleEndian, len(dst)
	dst, err := e.Compress(ctx, le.AppendUint32(dst, 0), plain)
	if err != nil {
		return dst[:at], err
	}
	n := uint32(len(dst) - at - 4)
	if int(n) >= len(plain) && !h.Legacy {
		dst = append(dst[:at+4], plain...)
		n = uint32(len(plain)) | Stored
	}
	le.PutUint32(dst[at:], n)
	if h.BlockChecksum {
		dst = le.AppendUint32(dst, xxh32.Sum(dst[at+4:]))
	}
	return dst, nil
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Compressed again by LZ4"
}

func (Op) Encodes() {}

// Estimate: HC level 9 on every core of a small machine.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 60e6} }

func (Op) Parallel() string { return "Build: blocks compressed on every core" }

func parse(params json.RawMessage) (header []byte, h Header, e Encoder, err error) {
	var p Params
	if err = json.Unmarshal(params, &p); err != nil {
		return
	}
	if header, err = hex.DecodeString(p.Header); err != nil {
		return
	}
	if h, err = ParseHeader(header); err != nil {
		return
	}
	if h.Len != len(header) {
		return nil, h, e, fmt.Errorf("a header of %d bytes, given %d", h.Len, len(header))
	}
	e, err = p.Encoder()
	return
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, _, _, err := parse(params); err != nil {
		return err
	}
	if len(inputs) != 1 {
		return fmt.Errorf("want inputs [plain], got %d", len(inputs))
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	header, h, e, err := parse(params)
	if err != nil {
		return err
	}
	r, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer r.Close()
	var n int64
	write := func(b []byte) error {
		if n += int64(len(b)); n > size {
			return fmt.Errorf("compresses past %d bytes", size)
		}
		_, err := w.Write(b)
		return err
	}
	if err := write(header); err != nil {
		return err
	}
	workers := int(min(int64(runtime.GOMAXPROCS(0)), inputs[0].Size()/int64(h.BlockSize)+1))
	plain, packed := make([]byte, workers*h.BlockSize), make([][]byte, workers)
	sum := xxh32.New()
	for done := false; !done; {
		k, err := io.ReadFull(r, plain)
		if done = err == io.EOF || err == io.ErrUnexpectedEOF; err != nil && !done {
			return err
		}
		var g errgroup.Group
		if h.ContentChecksum {
			g.Go(func() error {
				sum.Write(plain[:k])
				return nil
			})
		}
		blocks := 0
		for b := range slices.Chunk(plain[:k], h.BlockSize) {
			i := blocks
			blocks++
			g.Go(func() (err error) {
				packed[i], err = e.AppendBlock(ctx, packed[i][:0], b, h)
				return err
			})
		}
		if err := g.Wait(); err != nil {
			return err
		}
		for _, b := range packed[:blocks] {
			if err := write(b); err != nil {
				return err
			}
		}
	}
	var end []byte
	if !h.Legacy {
		end = make([]byte, 4, 8)
	}
	if h.ContentChecksum {
		end = binary.LittleEndian.AppendUint32(end, sum.Sum32())
	}
	if err := write(end); err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("compresses to %d bytes, want %d", n, size)
	}
	return nil
}
