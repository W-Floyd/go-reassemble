// Package aescbc is the aes-cbc@1 op: its input encrypted with AES, as an encrypted image
// or package member was. inputs: [plaintext]; params:
//
//	{"key": hex, "iv": hex, "mode": "cbc"|"ecb", "iv_prefix": bool, "padding": "pkcs7"|"none"}
//
// The key is in the recipe: stores are trusted. iv_prefix writes the IV as the output's
// first block, as some formats carry it. With padding "none" the input must be whole
// blocks. AES and CBC are standards, so this version needs no pinned implementation.
package aescbc

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "aes-cbc", Version: 1}

type Params struct {
	Key      string `json:"key"`
	IV       string `json:"iv,omitempty"`
	Mode     string `json:"mode"`
	IVPrefix bool   `json:"iv_prefix,omitempty"`
	Padding  string `json:"padding"`
}

// OutputSize is the ciphertext's size for a plaintext of n bytes, or -1 if p cannot
// encrypt it.
func (p Params) OutputSize(n int64) int64 {
	switch p.Padding {
	case "pkcs7":
		n += aes.BlockSize - n%aes.BlockSize
	case "none":
		if n%aes.BlockSize != 0 {
			return -1
		}
	}
	if p.IVPrefix {
		n += aes.BlockSize
	}
	return n
}

type Op struct{}

func (Op) ID() reassemble.OpID        { return ID }
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 500e6} }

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
	switch {
	case p.Mode == "cbc" && len(p.iv) != aes.BlockSize:
		return p, fmt.Errorf("cbc needs a %d-byte iv, got %d", aes.BlockSize, len(p.iv))
	case p.Mode == "ecb" && (len(p.iv) != 0 || p.IVPrefix):
		return p, errors.New("ecb takes no iv")
	case p.Mode != "cbc" && p.Mode != "ecb":
		return p, fmt.Errorf("unknown mode %q", p.Mode)
	case p.Padding != "pkcs7" && p.Padding != "none":
		return p, fmt.Errorf("unknown padding %q", p.Padding)
	}
	return p, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	if len(inputs) != 1 {
		return fmt.Errorf("want one input, got %d", len(inputs))
	}
	if got := p.OutputSize(inputs[0]); got != size {
		return fmt.Errorf("%d bytes encrypt to %d, not %d", inputs[0], got, size)
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	n := inputs[0].Size()
	if got := p.OutputSize(n); got != size {
		return fmt.Errorf("%d bytes encrypt to %d, not %d", n, got, size)
	}
	r, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer r.Close()
	var enc func(dst, src []byte)
	if p.Mode == "cbc" {
		enc = cipher.NewCBCEncrypter(p.block, p.iv).CryptBlocks // chains across calls
	} else {
		enc = func(dst, src []byte) {
			for i := 0; i < len(src); i += aes.BlockSize {
				p.block.Encrypt(dst[i:], src[i:])
			}
		}
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	if p.IVPrefix {
		if _, err := bw.Write(p.iv); err != nil {
			return err
		}
	}
	buf := make([]byte, 1<<20)
	for done := int64(0); ; {
		if err := ctx.Err(); err != nil {
			return err
		}
		k, err := io.ReadFull(r, buf[:min(int64(len(buf)), n-done)])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		done += int64(k)
		chunk := buf[:k]
		if done == n {
			if p.Padding == "pkcs7" {
				pad := aes.BlockSize - k%aes.BlockSize
				for range pad {
					chunk = append(chunk, byte(pad))
				}
			}
			enc(chunk, chunk)
			if _, err := bw.Write(chunk); err != nil {
				return err
			}
			return bw.Flush()
		}
		if k == 0 {
			return io.ErrUnexpectedEOF
		}
		// Not the end, so k is the whole buffer: whole blocks.
		enc(chunk, chunk)
		if _, err := bw.Write(chunk); err != nil {
			return err
		}
	}
}

// Invertible: Build of what Decrypt reads gives back the ciphertext it read, Decrypt having
// checked the framing; TestInverse checks it.
func (Op) Invertible() {}

// Plain reads the plaintext that an aes-cbc@1 of its params encrypts to a ciphertext, as
// the op's reassemble.Inverse.
type Plain struct {
	p      parsed
	ct     io.ReaderAt
	base   int64 // ciphertext offset of plaintext offset 0: the IV, in front
	size   int64
	params Params
}

// Decrypt reads ct, of ctSize bytes, as plaintext under params, once its framing is such
// that encrypting the plaintext again gives ct: an IV in front is the params' IV, and a
// pkcs7 pad is whole.
func Decrypt(params Params, ct io.ReaderAt, ctSize int64) (*Plain, error) {
	raw, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	p, err := parse(raw)
	if err != nil {
		return nil, err
	}
	d := &Plain{p: p, ct: ct, params: params}
	if p.IVPrefix {
		d.base = aes.BlockSize
		iv := make([]byte, aes.BlockSize)
		if _, err := ct.ReadAt(iv, 0); err != nil && err != io.EOF || !bytes.Equal(iv, p.iv) {
			return nil, errors.New("aescbc: the IV in front is not the params' IV")
		}
	}
	body := ctSize - d.base
	if body < 0 || body%aes.BlockSize != 0 {
		return nil, fmt.Errorf("aescbc: %d bytes of ciphertext are not whole blocks", body)
	}
	d.size = body
	if p.Padding == "pkcs7" {
		if body == 0 {
			return nil, errors.New("aescbc: no block for a pkcs7 pad")
		}
		last := make([]byte, aes.BlockSize)
		d.size = body // read the pad as plaintext
		if _, err := d.ReadAt(last, body-aes.BlockSize); err != nil && err != io.EOF {
			return nil, err
		}
		n := int(last[aes.BlockSize-1])
		if n < 1 || n > aes.BlockSize || bytes.Count(last[aes.BlockSize-n:], last[aes.BlockSize-1:]) != n {
			return nil, errors.New("aescbc: no whole pkcs7 pad")
		}
		d.size = body - int64(n)
	}
	if p.OutputSize(d.size) != ctSize {
		return nil, fmt.Errorf("aescbc: %d bytes of plaintext do not encrypt to %d", d.size, ctSize)
	}
	return d, nil
}

func (d *Plain) Size() int64 { return d.size }

func (d *Plain) Inverse() (reassemble.OpID, any, io.ReaderAt) { return ID, d.params, d.ct }

// ReadAt decrypts the blocks holding [off, off+len(b)): in CBC a block decrypts from itself
// and the ciphertext block before it.
func (d *Plain) ReadAt(b []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("aescbc: negative offset")
	}
	if off >= d.size {
		return 0, io.EOF
	}
	want := min(int64(len(b)), d.size-off)
	start := off &^ (aes.BlockSize - 1)
	end := (off + want + aes.BlockSize - 1) &^ (aes.BlockSize - 1)
	lead := int64(aes.BlockSize) // the ciphertext block chaining into start
	if d.p.Mode == "ecb" || start == 0 {
		lead = 0
	}
	buf := make([]byte, end-start+lead)
	if k, err := d.ct.ReadAt(buf, d.base+start-lead); k < len(buf) {
		if err == nil || err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, err
	}
	plain := buf[lead:]
	if d.p.Mode == "ecb" {
		for i := 0; i < len(plain); i += aes.BlockSize {
			d.p.block.Decrypt(plain[i:], plain[i:])
		}
	} else {
		iv := d.p.iv
		if lead > 0 {
			iv = slices.Clone(buf[:aes.BlockSize])
		}
		cipher.NewCBCDecrypter(d.p.block, iv).CryptBlocks(plain, plain)
	}
	n := copy(b, plain[off-start:])
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}
