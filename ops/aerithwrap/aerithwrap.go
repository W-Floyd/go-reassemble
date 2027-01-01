// Package aerithwrap is the aerithwrap@1 op: an aerith update container rebuilt
// from the plain disk image inside it. inputs: [image]; params:
//
//	{"header": hex}
//
// A container is a 6144-byte metadata header followed by a partitioned disk
// image stored in the clear. header is those first 6144 bytes, kept verbatim;
// Build writes the header, then copies the input after it to reproduce the
// container byte-for-byte. The header's slots are each encrypted, but the
// recipe does not decrypt them: kept whole, the rebuild needs no key. It is
// Keyed only to keep 6 KiB of it out of recipe listings.
package aerithwrap

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "aerithwrap", Version: 1}

// HeaderLen is the verbatim metadata header in front of the image, 0x1800 in
// every known container.
const HeaderLen = 0x1800

type Params struct {
	Header string `json:"header"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string { return "Wrapped again (aerith container)" }

func (Op) Encodes()                   {}
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 2e9} }

// Keyed: params hold the header.
func (Op) Keyed() {}

func parse(params json.RawMessage) (hdr []byte, err error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}
	if hdr, err = hex.DecodeString(p.Header); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	if len(hdr) != HeaderLen {
		return nil, fmt.Errorf("header is %d bytes, not %d", len(hdr), HeaderLen)
	}
	return hdr, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, err := parse(params); err != nil {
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
	hdr, err := parse(params)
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
	buf := make([]byte, 1<<20)
	for done := int64(0); done < n; {
		if err := ctx.Err(); err != nil {
			return err
		}
		m, err := io.ReadFull(r, buf[:min(int64(len(buf)), n-done)])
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
