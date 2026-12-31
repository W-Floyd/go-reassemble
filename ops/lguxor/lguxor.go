// Package lguxor is the lguxor@1 op: an LGU0/ULC2 update container rebuilt from
// the plain archive inside it. inputs: [payload]; params:
//
//	{"header": hex, "pad": hex}
//
// A container is a 1024-byte header followed by the payload XOR'd with a
// 1024-byte repeating pad. header is those first 1024 bytes, kept verbatim; pad
// is the obfuscation key. Build writes the header, then XORs the input with the
// pad to reproduce the container byte-for-byte. The pad is a fixed property of
// the format, not a secret, and travels in the recipe so a rebuild needs nothing
// else; it is Keyed only to keep 1 KiB of it out of recipe listings.
package lguxor

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "lguxor", Version: 1}

// HeaderLen is the verbatim header in front of the payload; PadLen is the period
// of the repeating XOR pad. Both are 1024 in every known LGU0/ULC2 container.
const (
	HeaderLen = 1024
	PadLen    = 1024
)

type Params struct {
	Header string `json:"header"`
	Pad    string `json:"pad"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string { return "Wrapped again (LGU container)" }

func (Op) Encodes()                   {}
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 2e9} }

// Keyed: params hold the pad.
func (Op) Keyed() {}

func parse(params json.RawMessage) (hdr, pad []byte, err error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, nil, err
	}
	if hdr, err = hex.DecodeString(p.Header); err != nil {
		return nil, nil, fmt.Errorf("header: %w", err)
	}
	if pad, err = hex.DecodeString(p.Pad); err != nil {
		return nil, nil, fmt.Errorf("pad: %w", err)
	}
	if len(hdr) != HeaderLen {
		return nil, nil, fmt.Errorf("header is %d bytes, not %d", len(hdr), HeaderLen)
	}
	if len(pad) != PadLen {
		return nil, nil, fmt.Errorf("pad is %d bytes, not %d", len(pad), PadLen)
	}
	return hdr, pad, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, _, err := parse(params); err != nil {
		return err
	}
	if len(inputs) != 1 {
		return fmt.Errorf("want one input, got %d", len(inputs))
	}
	if inputs[0]+HeaderLen != size {
		return fmt.Errorf("%d bytes wrap to %d, not %d", inputs[0], inputs[0]+HeaderLen, size)
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	hdr, pad, err := parse(params)
	if err != nil {
		return err
	}
	n := inputs[0].Size()
	if n+HeaderLen != size {
		return fmt.Errorf("%d bytes wrap to %d, not %d", n, n+HeaderLen, size)
	}
	r, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer r.Close()
	bw := bufio.NewWriterSize(w, 1<<20)
	if _, err := bw.Write(hdr); err != nil {
		return err
	}
	buf := make([]byte, 1<<20) // a multiple of PadLen, so each read starts at pad phase j
	j := 0
	for done := int64(0); done < n; {
		if err := ctx.Err(); err != nil {
			return err
		}
		m, err := io.ReadFull(r, buf[:min(int64(len(buf)), n-done)])
		for i := 0; i < m; i++ {
			buf[i] ^= pad[j]
			if j++; j == PadLen {
				j = 0
			}
		}
		if _, werr := bw.Write(buf[:m]); werr != nil {
			return werr
		}
		done += int64(m)
		if err != nil && done < n {
			return io.ErrUnexpectedEOF
		}
	}
	return bw.Flush()
}
