// Package aescbc is the aes-cbc@1 op: its input encrypted with AES, as an encrypted image
// or package member was. inputs: [plaintext] or, in CBC, [plaintext, checkpoints]; params:
//
//	{"key": hex, "iv": hex, "mode": "cbc"|"ecb", "iv_prefix": bool, "padding": "pkcs7"|"none",
//	 "checkpoint": bytes}
//
// The key is in the recipe: stores are trusted. iv_prefix writes the IV as the output's
// first block, as some formats carry it. With padding "none" the input must be whole
// blocks. AES and CBC are standards, so this version needs no pinned implementation.
//
// CBC chains each block to the ciphertext block before it, so a range is encrypted from the
// nearest point whose chaining block is known: the checkpoints input holds, for every
// multiple k of checkpoint inside the ciphertext after any IV in front, the block ending
// there, 16 bytes each in order. A build checks them as it passes; without them a range is
// encrypted from the start. ECB needs none.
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
	// Checkpoint is the spacing of the checkpoints input, a multiple of the block size; 0:
	// none.
	Checkpoint int64 `json:"checkpoint,omitempty"`
}

// DefaultCheckpoint is the checkpoint spacing analysis records: a range encrypts at most this
// much before it, and an index costs 16 bytes per 4 MiB.
const DefaultCheckpoint = 4 << 20

// Checkpoints is how many checkpoints a ciphertext of body bytes, after any IV in front, has.
func (p Params) Checkpoints(body int64) int64 {
	if p.Mode != "cbc" || p.Checkpoint <= 0 || body <= 0 {
		return 0
	}
	return (body - 1) / p.Checkpoint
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

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Encrypted again (AES-CBC)"
}

func (Op) Encodes()                   {}
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 500e6} }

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
	switch {
	case p.Mode == "cbc" && len(p.iv) != aes.BlockSize:
		return p, fmt.Errorf("cbc needs a %d-byte iv, got %d", aes.BlockSize, len(p.iv))
	case p.Mode == "ecb" && (len(p.iv) != 0 || p.IVPrefix):
		return p, errors.New("ecb takes no iv")
	case p.Mode != "cbc" && p.Mode != "ecb":
		return p, fmt.Errorf("unknown mode %q", p.Mode)
	case p.Padding != "pkcs7" && p.Padding != "none":
		return p, fmt.Errorf("unknown padding %q", p.Padding)
	case p.Checkpoint < 0 || p.Checkpoint%aes.BlockSize != 0 || p.Checkpoint > 0 && p.Mode != "cbc":
		return p, fmt.Errorf("checkpoint %d: want a multiple of %d, in cbc", p.Checkpoint, aes.BlockSize)
	}
	return p, nil
}

// prefix is the bytes in front of the ciphertext proper: the IV, if written there.
func (p parsed) prefix() int64 {
	if p.IVPrefix {
		return aes.BlockSize
	}
	return 0
}

// checkInputs checks inputs' sizes against p and the output's size.
func (p parsed) checkInputs(inputs []int64, size int64) error {
	want := 1
	if p.Checkpoint > 0 {
		want = 2
	}
	if len(inputs) != want {
		return fmt.Errorf("want %d inputs, got %d", want, len(inputs))
	}
	if got := p.OutputSize(inputs[0]); got != size {
		return fmt.Errorf("%d bytes encrypt to %d, not %d", inputs[0], got, size)
	}
	if want == 2 {
		if n := p.Checkpoints(size - p.prefix()); inputs[1] != n*aes.BlockSize {
			return fmt.Errorf("%d bytes of checkpoints, want %d", inputs[1], n*aes.BlockSize)
		}
	}
	return nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	return p.checkInputs(inputs, size)
}

func sizes(inputs []reassemble.Input) []int64 {
	out := make([]int64, len(inputs))
	for i, in := range inputs {
		out[i] = in.Size()
	}
	return out
}

// checkpoints reads inputs' checkpoints, nil if there are none.
func checkpoints(inputs []reassemble.Input) ([]byte, error) {
	if len(inputs) < 2 {
		return nil, nil
	}
	r, err := inputs[1].Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	return encrypt(ctx, params, inputs, size, 0, size, w)
}

// BuildRange encrypts from the checkpoint before off (in ECB, off's block) to the range's end.
func (Op) BuildRange(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	return encrypt(ctx, params, inputs, size, off, n, w)
}

func (Op) RangeCost() string {
	return "cbc: from the checkpoint before it (4 MiB apart), without checkpoints from the start; ecb: its own blocks"
}

// encrypt writes [off, off+n) of the output, encrypting from the nearest point before it
// whose chaining block is known, and checking every checkpoint it passes.
func encrypt(ctx context.Context, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	if err := p.checkInputs(sizes(inputs), size); err != nil {
		return err
	}
	cps, err := checkpoints(inputs)
	if err != nil {
		return err
	}
	if off < 0 || n < 0 {
		return fmt.Errorf("aescbc: range [%d, +%d)", off, n)
	}
	n = min(n, size-off)
	if n <= 0 {
		return nil
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	pre := p.prefix()
	if off < pre {
		k := min(pre-off, n)
		if _, err := bw.Write(p.iv[off : off+k]); err != nil {
			return err
		}
		off, n = off+k, n-k
	}
	// From here, offsets are into the ciphertext after the prefix, block for block the
	// plaintext's: from, the block encryption starts at; skip, what is written of it.
	body, plainN := size-pre, inputs[0].Size()
	off -= pre
	from := off &^ (aes.BlockSize - 1)
	chain := p.iv
	if p.Mode == "cbc" {
		from = 0
		if k := off / max(p.Checkpoint, 1); cps != nil && k > 0 {
			from = k * p.Checkpoint
			chain = cps[(k-1)*aes.BlockSize : k*aes.BlockSize]
		}
	}
	end := min(body, (off+n+aes.BlockSize-1)&^(aes.BlockSize-1))
	skip, left := off-from, n
	var r io.ReadCloser
	if from < plainN {
		if r, err = inputs[0].OpenRange(from, min(end, plainN)-from); err != nil {
			return err
		}
		defer r.Close()
	}
	var enc func(dst, src []byte)
	if p.Mode == "cbc" {
		enc = cipher.NewCBCEncrypter(p.block, chain).CryptBlocks // chains across calls
	} else {
		enc = func(dst, src []byte) {
			for i := 0; i < len(src); i += aes.BlockSize {
				p.block.Encrypt(dst[i:], src[i:])
			}
		}
	}
	b, free := reassemble.Buffer(1<<20 + aes.BlockSize)
	defer free()
	buf := b[:1<<20]
	for at := from; at < end && left > 0; {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := buf[:min(int64(len(buf)), end-at)]
		plain := min(int64(len(chunk)), max(0, plainN-at))
		if plain > 0 {
			if _, err := io.ReadFull(r, chunk[:plain]); err != nil {
				return err
			}
		}
		if int64(len(chunk)) > plain { // the pkcs7 pad, in the last block
			pad := byte(body - plainN)
			for i := plain; i < int64(len(chunk)); i++ {
				chunk[i] = pad
			}
		}
		enc(chunk, chunk)
		if cps != nil {
			// Checkpoints ending inside this chunk: each the block before k*Checkpoint.
			for k := at/p.Checkpoint + 1; k*p.Checkpoint <= at+int64(len(chunk)) && k <= int64(len(cps))/aes.BlockSize; k++ {
				c := k*p.Checkpoint - at
				if !bytes.Equal(chunk[c-aes.BlockSize:c], cps[(k-1)*aes.BlockSize:k*aes.BlockSize]) {
					return fmt.Errorf("aescbc: checkpoint %d is not the ciphertext there", k)
				}
			}
		}
		out := chunk[min(skip, int64(len(chunk))):]
		skip -= int64(len(chunk)) - int64(len(out))
		out = out[:min(int64(len(out)), left)]
		if _, err := bw.Write(out); err != nil {
			return err
		}
		left -= int64(len(out))
		at += int64(len(chunk))
	}
	return bw.Flush()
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
	buf, free := reassemble.Buffer(int(end - start + lead))
	defer free()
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
