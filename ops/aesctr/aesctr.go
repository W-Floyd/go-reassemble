// Package aesctr is the aes-ctr@1 op: its input XORed with an AES counter-mode keystream, as an
// encrypted container's body was, framed by the container's head and tail. inputs:
// [plaintext] or, framed, [plaintext, frame]; params:
//
//	{"key": hex, "iv": hex, "offset": bytes, "head": bytes, "tail": bytes}
//
// The key (16, 24 or 32 bytes) is in the recipe: stores are trusted. iv is the counter block
// at keystream byte 0, incremented as a 128-bit big-endian number; offset is the keystream
// byte the ciphertext's first byte is XORed with. The output is the frame's first head bytes,
// the ciphertext, as long as the plaintext, then its last tail bytes. AES and CTR are
// standards, so this version needs no pinned implementation.
//
// The counter for any byte is computed, so a range is XORed from its own block.
package aesctr

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "aes-ctr", Version: 1}

type Params struct {
	Key string `json:"key"`
	IV  string `json:"iv"`
	// Offset is the keystream byte the ciphertext starts at.
	Offset int64 `json:"offset,omitempty"`
	// Head and Tail are the bytes of the frame input before and after the ciphertext.
	Head int64 `json:"head,omitempty"`
	Tail int64 `json:"tail,omitempty"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Encrypted again (AES-CTR)"
}

func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1e9} }

// Keyed: params hold the key.
func (Op) Keyed() {}

type parsed struct {
	Params
	block cipher.Block
	iv    []byte
}

func parse(params json.RawMessage) (parsed, error) {
	var p parsed
	if err := json.Unmarshal(params, &p.Params); err != nil {
		return p, err
	}
	key, err := hex.DecodeString(p.Key)
	if err != nil {
		return p, fmt.Errorf("key: %w", err)
	}
	if p.block, err = aes.NewCipher(key); err != nil {
		return p, err
	}
	if p.iv, err = hex.DecodeString(p.IV); err != nil {
		return p, fmt.Errorf("iv: %w", err)
	}
	if len(p.iv) != aes.BlockSize {
		return p, fmt.Errorf("ctr needs a %d-byte iv, got %d", aes.BlockSize, len(p.iv))
	}
	if p.Offset < 0 || p.Head < 0 || p.Tail < 0 {
		return p, fmt.Errorf("offset %d, head %d, tail %d", p.Offset, p.Head, p.Tail)
	}
	return p, nil
}

func (p parsed) framed() bool { return p.Head+p.Tail > 0 }

// checkInputs checks inputs' sizes against p and the output's size.
func (p parsed) checkInputs(inputs []int64, size int64) error {
	want := 1
	if p.framed() {
		want = 2
	}
	if len(inputs) != want {
		return fmt.Errorf("want %d inputs, got %d", want, len(inputs))
	}
	if want == 2 && inputs[1] != p.Head+p.Tail {
		return fmt.Errorf("a frame of %d bytes, want %d", inputs[1], p.Head+p.Tail)
	}
	if got := inputs[0] + p.Head + p.Tail; got != size {
		return fmt.Errorf("%d bytes encrypt to %d, not %d", inputs[0], got, size)
	}
	return nil
}

func sizes(inputs []reassemble.Input) []int64 {
	out := make([]int64, len(inputs))
	for i, in := range inputs {
		out[i] = in.Size()
	}
	return out
}

// stream is the keystream from byte at: the counter is the iv plus at's block, wrapping at
// 128 bits as cipher.NewCTR's does, and the block's first at%16 bytes are used up.
func (p parsed) stream(at int64) cipher.Stream {
	c := new(big.Int).SetBytes(p.iv)
	c.Add(c, big.NewInt(at/aes.BlockSize))
	ctr := make([]byte, aes.BlockSize)
	b := c.Bytes()
	if len(b) > aes.BlockSize {
		b = b[len(b)-aes.BlockSize:]
	}
	copy(ctr[aes.BlockSize-len(b):], b)
	s := cipher.NewCTR(p.block, ctr)
	var skip [aes.BlockSize]byte
	s.XORKeyStream(skip[:at%aes.BlockSize], skip[:at%aes.BlockSize])
	return s
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	return p.checkInputs(inputs, size)
}

func (o Op) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	return o.BuildRange(ctx, env, params, inputs, size, 0, size, w)
}

// BuildRange writes the head, ciphertext and tail bytes of [off, off+n): the frame's for the
// head and tail, the plaintext's XORed from the keystream at its own offset between.
func (Op) BuildRange(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	if err := p.checkInputs(sizes(inputs), size); err != nil {
		return err
	}
	if off < 0 || n < 0 {
		return fmt.Errorf("aesctr: range [%d, +%d)", off, n)
	}
	end := min(off+n, size)
	bw := bufio.NewWriterSize(w, 1<<20)
	body := size - p.Tail
	// The frame's bytes [from, to), of its head or tail.
	frame := func(from, to int64) error {
		if from >= to {
			return nil
		}
		r, err := inputs[1].OpenRange(from, to-from)
		if err != nil {
			return err
		}
		defer r.Close()
		if k, err := io.CopyN(bw, r, to-from); err != nil {
			return fmt.Errorf("aesctr: frame: %d of %d bytes: %w", k, to-from, err)
		}
		return nil
	}
	if err := frame(off, min(end, p.Head)); err != nil {
		return err
	}
	if from, to := max(off, p.Head), min(end, body); from < to {
		r, err := inputs[0].OpenRange(from-p.Head, to-from)
		if err != nil {
			return err
		}
		defer r.Close()
		s := p.stream(p.Offset + from - p.Head)
		buf := make([]byte, 1<<20)
		for left := to - from; left > 0; {
			if err := ctx.Err(); err != nil {
				return err
			}
			k := min(int64(len(buf)), left)
			if _, err := io.ReadFull(r, buf[:k]); err != nil {
				return err
			}
			s.XORKeyStream(buf[:k], buf[:k])
			if _, err := bw.Write(buf[:k]); err != nil {
				return err
			}
			left -= k
		}
	}
	if err := frame(p.Head+max(off, body)-body, p.Head+end-body); err != nil {
		return err
	}
	return bw.Flush()
}

func (Op) RangeCost() string { return "its own bytes: the counter is computed for any offset" }

// Invertible: CTR is its own inverse, so Build of what Decrypt reads, framed by the head and
// tail it read past, gives back the container it read; TestInverse checks it.
func (Op) Invertible() {}

// Framed: a proof from Decrypt holds once the recipe's frame input is the container's head
// and tail.
func (Op) Framed(params json.RawMessage) (head, tail int64, err error) {
	p, err := parse(params)
	return p.Head, p.Tail, err
}

// Plain reads the plaintext that an aes-ctr@1 of its params encrypts to a ciphertext, as the
// op's reassemble.Inverse.
type Plain struct {
	p      parsed
	ct     io.ReaderAt
	size   int64
	params Params
}

// Decrypt reads ct, of ctSize bytes, as plaintext under params: what lies between its head and
// tail.
func Decrypt(params Params, ct io.ReaderAt, ctSize int64) (*Plain, error) {
	raw, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	p, err := parse(raw)
	if err != nil {
		return nil, err
	}
	if ctSize < p.Head+p.Tail {
		return nil, fmt.Errorf("aesctr: %d bytes hold no %d-byte head and %d-byte tail", ctSize, p.Head, p.Tail)
	}
	return &Plain{p: p, ct: ct, size: ctSize - p.Head - p.Tail, params: params}, nil
}

func (d *Plain) Size() int64 { return d.size }

func (d *Plain) Inverse() (reassemble.OpID, any, io.ReaderAt) { return ID, d.params, d.ct }

func (d *Plain) ReadAt(b []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("aesctr: negative offset")
	}
	if off >= d.size {
		return 0, io.EOF
	}
	want := min(int64(len(b)), d.size-off)
	k, err := d.ct.ReadAt(b[:want], d.p.Head+off)
	d.p.stream(d.p.Offset+off).XORKeyStream(b[:k], b[:k])
	if int64(k) < want {
		if err == nil || err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return k, err
	}
	if int64(k) < int64(len(b)) {
		return k, io.EOF
	}
	return k, nil
}
