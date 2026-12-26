package lzma

import (
	"fmt"
	"io"

	"github.com/W-Floyd/go-lzma/lzma"
)

const (
	// PropsLen is the length of a stream's settings as .lzma files and others write them.
	PropsLen = 5

	minDict = 4 << 10
	// maxDict bounds an encoder's memory: BT4 takes over 10 times its dictionary.
	maxDict = 256 << 20
)

// Props are what a decoder must be told of a stream.
type Props struct {
	LC, LP, PB int
	Dict       uint32
}

// ParseProps reads the PropsLen bytes at the start of b. It refuses what liblzma cannot take:
// lc and lp over 4 together.
func ParseProps(b []byte) (Props, error) {
	if len(b) < PropsLen {
		return Props{}, io.ErrUnexpectedEOF
	}
	d := int(b[0])
	p := Props{d % 9, d / 9 % 5, d / 45, uint32(b[1]) | uint32(b[2])<<8 | uint32(b[3])<<16 | uint32(b[4])<<24}
	switch {
	case d >= 9*5*5 || p.LC+p.LP > 4:
		return p, fmt.Errorf("lzma: properties %#x", d)
	case p.Dict < minDict || p.Dict > maxDict:
		return p, fmt.Errorf("lzma: a dictionary of %d bytes", p.Dict)
	}
	return p, nil
}

// history is the plain text before pos that an encoder resumed there needs.
func (p Props) history(pos int64) int64 { return min(pos, int64(p.Dict)) }

// NewDecoder reads what a raw stream holds, up to its end marker. It reads the first of r.
func NewDecoder(r io.Reader, p Props) (*lzma.RawReader, error) {
	return lzma.NewRawReader(r, lzma.Header{Props: lzma.Props{LC: p.LC, LP: p.LP, PB: p.PB}, DictSize: p.Dict, Size: -1})
}

// Settings are an encoder's choices, which a stream does not say.
type Settings struct {
	Fast   bool   // liblzma's LZMA_MODE_FAST, not LZMA_MODE_NORMAL
	Finder string // a key of finders
	Nice   int
	Depth  int // 0 for the finder's own
}

var finders = map[string]lzma.Finder{"hc3": lzma.HC3, "hc4": lzma.HC4, "bt2": lzma.BT2, "bt3": lzma.BT3, "bt4": lzma.BT4}

func (s Settings) check() error {
	switch _, ok := finders[s.Finder]; {
	case !ok:
		return fmt.Errorf("lzma: finder %q", s.Finder)
	case s.Nice < 5 || s.Nice > 273:
		return fmt.Errorf("lzma: nice length %d", s.Nice)
	case s.Depth < 0 || s.Depth > 1<<20:
		return fmt.Errorf("lzma: depth %d", s.Depth)
	}
	return nil
}

// Encoder is liblzma's of p and s. Its release is part of what lzma@1 means: never change it.
func Encoder(p Props, s Settings) (lzma.XZ, error) {
	return lzma.XZ{
		Release:  lzma.XZ5_8_5,
		Props:    lzma.Props{LC: p.LC, LP: p.LP, PB: p.PB},
		DictSize: p.Dict,
		Fast:     s.Fast,
		Finder:   finders[s.Finder],
		Nice:     s.Nice,
		Depth:    s.Depth,
	}, s.check()
}
