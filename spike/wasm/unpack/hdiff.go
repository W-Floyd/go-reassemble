package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/klauspost/compress/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// hdiffOp is hdiffpatch@1's Build in Go: HDiffPatch's patch_single_stream over its single
// compressed diff ("HDIFFSF20"). After a header, steps, until every cover is out: the lengths
// of its covers and of its run-length-coded differences, those, and the bytes no cover gives.
type hdiffOp struct{}

const maxStep = 64 << 20

func (hdiffOp) ID() reassemble.OpID                   { return reassemble.OpID{Name: "hdiffpatch", Version: 1} }
func (hdiffOp) Estimate() reassemble.Speed            { return reassemble.Speed{Throughput: 200e6} }
func (hdiffOp) DecodeMemory(base, target int64) int64 { return maxStep }
func (hdiffOp) HoldsBase(bool) bool                   { return false }

func (hdiffOp) Check(params json.RawMessage, inputs []int64, size int64) error {
	if string(params) != "{}" || len(inputs) != 2 {
		return fmt.Errorf("want no params, and inputs [base, patch]")
	}
	return nil
}

func (hdiffOp) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	base, err := inputs[0].ReaderAt()
	if err != nil {
		return err
	}
	p, err := inputs[1].Open()
	if err != nil {
		return err
	}
	defer p.Close()
	bw := bufio.NewWriterSize(w, 1<<18)
	if err := patch(ctx, base, inputs[0].Size(), bufio.NewReaderSize(p, 1<<18), size, bw); err != nil {
		return fmt.Errorf("hdiffpatch: %w", err)
	}
	return bw.Flush()
}

var errPatch = errors.New("bad patch")

// tagged reads HDiffPatch's packed integer from r, its first byte's top tag bits not its own.
func tagged(r io.ByteReader, tag uint) (v uint64, top byte, err error) {
	c, err := r.ReadByte()
	if err != nil {
		return 0, 0, err
	}
	top = c >> (8 - tag)
	more := c&(1<<(7-tag)) != 0
	v = uint64(c & (1<<(7-tag) - 1))
	for more {
		if v>>57 != 0 {
			return 0, 0, errPatch
		}
		if c, err = r.ReadByte(); err != nil {
			return 0, 0, err
		}
		v, more = v<<7|uint64(c&0x7f), c&0x80 != 0
	}
	if v > math.MaxInt64 {
		return 0, 0, errPatch
	}
	return v, top, nil
}

// step reads a step's buffers.
type step struct{ b []byte }

func (s *step) ReadByte() (byte, error) {
	if len(s.b) == 0 {
		return 0, errPatch
	}
	c := s.b[0]
	s.b = s.b[1:]
	return c, nil
}

func (s *step) int() (int64, error) { v, _, err := tagged(s, 0); return int64(v), err }

func patch(ctx context.Context, old io.ReaderAt, oldSize int64, p *bufio.Reader, size int64, w io.Writer) error {
	kind, err := p.ReadString(0)
	if err != nil {
		return err
	}
	if kind != "HDIFFSF20&zstd\x00" && kind != "HDIFFSF20&\x00" {
		return fmt.Errorf("not a patch this reads: %q", kind)
	}
	var h [6]int64 // new size, old size, covers, step memory, uncompressed, compressed
	for i := range h {
		v, _, err := tagged(p, 0)
		if err != nil {
			return err
		}
		h[i] = int64(v)
	}
	if h[0] != size || h[1] != oldSize {
		return fmt.Errorf("patch is of %d bytes to %d, not %d to %d", h[1], h[0], oldSize, size)
	}
	if h[3] > maxStep {
		return errors.New("patch needs too large a step")
	}
	d := p
	if h[5] != 0 {
		z, err := zstd.NewReader(io.LimitReader(p, h[5]), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(1<<30))
		if err != nil {
			return err
		}
		defer z.Close()
		d = bufio.NewReaderSize(z, 1<<18)
	}
	var at, oldEnd int64 // of the output, and of the last cover in old
	buf := make([]byte, 0, h[3])
	block := make([]byte, 256<<10)
	for covers := h[2]; covers > 0; {
		if err := ctx.Err(); err != nil {
			return err
		}
		nc, _, err1 := tagged(d, 0)
		nr, _, err2 := tagged(d, 0)
		if err := errors.Join(err1, err2); err != nil {
			return err
		}
		if nc > uint64(h[3]) || nr > uint64(h[3])-nc || nc == 0 {
			return errPatch
		}
		buf = buf[:nc+nr]
		if _, err := io.ReadFull(d, buf); err != nil {
			return err
		}
		cs, rle := &step{buf[:nc]}, runs{s: step{buf[nc:]}}
		for len(cs.b) > 0 {
			v, back, err := tagged(cs, 1)
			if err != nil {
				return err
			}
			skip, err1 := cs.int()
			n, err2 := cs.int()
			if err := errors.Join(err1, err2); err != nil {
				return err
			}
			from := oldEnd + int64(v)
			if back != 0 {
				from = oldEnd - int64(v)
			}
			if covers--; covers < 0 || skip > size-at || n > size-at-skip || from < 0 || from > oldSize || n > oldSize-from {
				return errPatch
			}
			if _, err := io.CopyN(w, d, skip); err != nil {
				return err
			}
			at += skip + n
			for oldEnd = from + n; from < oldEnd; {
				b := block[:min(int64(len(block)), oldEnd-from)]
				if k, err := old.ReadAt(b, from); k < len(b) {
					return fmt.Errorf("base at %d: %w", from, err)
				}
				if err := rle.add(b); err != nil {
					return err
				}
				if _, err := w.Write(b); err != nil {
					return err
				}
				from += int64(len(b))
			}
		}
	}
	if at != size {
		return errPatch
	}
	if _, err := d.ReadByte(); err != io.EOF {
		return errPatch
	}
	return nil
}

// runs are differences to add: in turn a count of zeros, and a count of bytes and them.
type runs struct {
	s         step
	zeros, vs int64
	bytesNext bool
}

func (r *runs) add(b []byte) error {
	for len(b) > 0 {
		switch {
		case r.zeros > 0:
			k := min(r.zeros, int64(len(b)))
			r.zeros, b = r.zeros-k, b[k:]
		case r.vs > 0:
			k := min(r.vs, int64(len(b)))
			d := r.s.b[:k]
			addTo(b[:k], d)
			r.s.b, r.vs, b = r.s.b[k:], r.vs-k, b[k:]
		default:
			n, err := r.s.int()
			if err != nil {
				return err
			}
			if r.bytesNext = !r.bytesNext; r.bytesNext { // zeros come first
				r.zeros = n
			} else if r.vs = n; n > int64(len(r.s.b)) {
				return errPatch
			}
		}
	}
	return nil
}

func addTo(b, d []byte) {
	const lo = 0x7f7f7f7f7f7f7f7f
	for len(b) >= 8 && len(d) >= 8 {
		x, y := binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint64(d)
		binary.LittleEndian.PutUint64(b, (x&lo+y&lo)^((x^y)&^lo))
		b, d = b[8:], d[8:]
	}
	for i := range d {
		b[i] += d[i]
	}
}
