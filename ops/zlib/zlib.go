// Package zlib is the zlib@1 op: a deflate stream (raw, or zlib-wrapped) as the pinned zlib
// (internal/zlib) compresses its plain text with the settings in params. inputs: [plain];
// params: {"level", "windowBits", "memLevel", "strategy"}, as deflateInit2 takes them;
// windowBits negative for a raw stream. A stream zlib made needs no corrections this way,
// where preflate's cost 24-38 bytes even then.
package zlib

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
	izlib "github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/ops/inflate"
)

var ID = reassemble.OpID{Name: "zlib", Version: 1}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Compressed again by zlib"
}

func (Op) Encodes() {}

// Unbuild skips a zlib stream's 2-byte header and its Adler-32.
func (Op) Unbuild(params json.RawMessage, size int64) (int, reassemble.OpID, any, bool) {
	p, err := parse(params)
	switch {
	case err != nil:
		return 0, reassemble.OpID{}, nil, false
	case p.WindowBits < 0:
		return 0, inflate.ID, inflate.Params{Length: size}, true
	}
	return 0, inflate.ID, inflate.Params{Offset: 2, Length: size - 6}, size >= 6
}

// Estimate: one core at level 6 on text.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 60e6} }

func parse(params json.RawMessage) (izlib.Params, error) {
	var p izlib.Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, err
	}
	w := p.WindowBits
	if w < 0 {
		w = -w
	}
	// The gzip wrapper (16 and up) writes a header no recipe vouches for: not offered.
	switch {
	case p.Level < 0 || p.Level > 9:
		return p, fmt.Errorf("level %d", p.Level)
	case w < 8 || w > 15:
		return p, fmt.Errorf("windowBits %d", p.WindowBits)
	case p.MemLevel < 1 || p.MemLevel > 9:
		return p, fmt.Errorf("memLevel %d", p.MemLevel)
	case p.Strategy < 0 || p.Strategy > 4:
		return p, fmt.Errorf("strategy %d", p.Strategy)
	}
	return p, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, err := parse(params); err != nil {
		return err
	}
	if len(inputs) != 1 {
		return fmt.Errorf("want inputs [plain], got %d", len(inputs))
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	r, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer r.Close()
	e, err := izlib.NewEncoder(p)
	if err != nil {
		return err
	}
	defer e.Close()
	var n int64
	var werr error
	emit := func(b []byte) bool {
		if n+int64(len(b)) > size {
			werr = fmt.Errorf("compresses past %d bytes", size)
			return false
		}
		_, werr = w.Write(b)
		n += int64(len(b))
		return werr == nil
	}
	buf, free := reassemble.Buffer(1 << 20)
	defer free()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		k, rerr := io.ReadFull(r, buf)
		finish := rerr == io.EOF || rerr == io.ErrUnexpectedEOF
		if rerr != nil && !finish {
			return rerr
		}
		if err := e.Write(buf[:k], finish, emit); err != nil {
			return err
		}
		if werr != nil {
			return werr
		}
		if finish {
			break
		}
	}
	if n != size {
		return errors.New("compresses to " + fmt.Sprint(n) + " bytes, want " + fmt.Sprint(size))
	}
	return nil
}
