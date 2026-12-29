// Package lzma is the lzma@1 op: a raw LZMA stream, ended by its marker, as liblzma 5.8.5
// compresses its plain text (go-lzma does here). inputs: [plain] or [plain, index]; params:
// {"header", "prefix", "mode", "finder", "nice", "depth"}: the 5 bytes of settings before the
// stream, as .lzma files begin, in hex; bytes compressed before the input's, in hex; and the
// encoder's own settings, as liblzma names them: mode "normal" or "fast", finder "bt4", "hc4"
// and so on, the nice length, and the depth, 0 for the finder's own.
//
// The index (BuildIndex) is the encoder's state at points of the stream. From one, given the
// dictionary of plain text before it, the encoder goes on alone: a build compresses the
// stretches between points at once, and a range only those it touches.
package lzma

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/W-Floyd/go-lzma/lzma"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "lzma", Version: 1}

// MaxPrefix bounds the prefix, which every read of the recipe parses.
const MaxPrefix = 64 << 10

type Params struct {
	Header string `json:"header"`
	Prefix string `json:"prefix,omitempty"`
	Mode   string `json:"mode"`
	Finder string `json:"finder"`
	Nice   int    `json:"nice"`
	Depth  int    `json:"depth,omitempty"`
}

// NewParams are the params of a stream after header, of prefix and then the input.
func NewParams(header, prefix []byte, s Settings) Params {
	p := Params{Header: hex.EncodeToString(header), Prefix: hex.EncodeToString(prefix), Mode: "normal", Finder: s.Finder, Nice: s.Nice, Depth: s.Depth}
	if s.Fast {
		p.Mode = "fast"
	}
	return p
}

type settings struct {
	header, prefix []byte
	props          Props
	enc            lzma.XZ
}

func parse(params json.RawMessage) (s settings, err error) {
	var p Params
	if err = json.Unmarshal(params, &p); err != nil {
		return
	}
	if s.header, err = hex.DecodeString(p.Header); err != nil {
		return
	}
	if len(s.header) != PropsLen {
		return s, fmt.Errorf("a header of %d bytes", len(s.header))
	}
	if s.props, err = ParseProps(s.header); err != nil {
		return
	}
	if s.prefix, err = hex.DecodeString(p.Prefix); err != nil {
		return
	}
	if len(s.prefix) > MaxPrefix {
		return s, fmt.Errorf("a prefix of %d bytes", len(s.prefix))
	}
	if p.Mode != "normal" && p.Mode != "fast" {
		return s, fmt.Errorf("mode %q", p.Mode)
	}
	s.enc, err = Encoder(s.props, Settings{Fast: p.Mode == "fast", Finder: p.Finder, Nice: p.Nice, Depth: p.Depth})
	return
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Compressed again by LZMA"
}

func (Op) Encodes() {}

func (Op) RangeCost() string {
	return "the stretches owning it (two dictionaries of plain text, at least 16 MiB, 5-40 s each), stretches cached; without an index, from the start"
}

// FirstByte is a stretch's time: a range waits for the one it begins in, whole.
func (o Op) FirstByte(params json.RawMessage, inputs []int64, size int64) time.Duration {
	stretch := size
	if s, err := parse(params); err == nil && len(inputs) == 2 {
		stretch = min(size, Spacing(s.props)) // of plain text: at most as much compressed
	}
	return time.Duration(o.Estimate().Seconds(stretch) * float64(time.Second))
}

// Estimate: one core of a busy server, a 1 GiB image to 423 MB.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1.1e6} }

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, err := parse(params); err != nil {
		return err
	}
	if size <= PropsLen {
		return fmt.Errorf("a stream of %d bytes", size)
	}
	if len(inputs) != 1 && len(inputs) != 2 {
		return fmt.Errorf("want inputs [plain, index], the second if there is one, got %d", len(inputs))
	}
	if len(inputs) == 2 && inputs[1] > maxIndex {
		return fmt.Errorf("index is %d bytes, over %d", inputs[1], maxIndex)
	}
	return nil
}
