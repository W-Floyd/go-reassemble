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
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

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
