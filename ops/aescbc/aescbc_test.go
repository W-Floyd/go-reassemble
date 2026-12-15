package aescbc

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

type input []byte

func (b input) Size() int64                    { return int64(len(b)) }
func (b input) Open() (io.ReadCloser, error)   { return io.NopCloser(bytes.NewReader(b)), nil }
func (b input) ReaderAt() (io.ReaderAt, error) { return bytes.NewReader(b), nil }
func (b input) Stored() bool                   { return true }

func (b input) OpenRange(off, n int64) (io.ReadCloser, error) {
	if off < 0 || n < 0 {
		return nil, fmt.Errorf("negative range [%d, +%d)", off, n)
	}
	if off >= int64(len(b)) {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return io.NopCloser(bytes.NewReader(b[off : off+min(n, int64(len(b))-off)])), nil
}

func build(t *testing.T, p Params, plain []byte) []byte {
	t.Helper()
	raw, _ := json.Marshal(p)
	var out bytes.Buffer
	if err := (Op{}).Build(context.Background(), nil, raw, []reassemble.Input{input(plain)}, p.OutputSize(int64(len(plain))), &out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// TestInverse checks Invertible's promise: what Decrypt reads builds back to its ciphertext,
// and a framing that would not is refused.
func TestInverse(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	key, iv := make([]byte, 16), make([]byte, 16)
	for i := range key {
		key[i], iv[i] = byte(r.Uint32()), byte(r.Uint32())
	}
	k, v := hex.EncodeToString(key), hex.EncodeToString(iv)
	plain := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	tests := []struct {
		name   string
		p      Params
		n      int
		tamper func(ct []byte) // breaks the framing: Decrypt must refuse
	}{
		{name: "cbc", p: Params{Key: k, IV: v, Mode: "cbc", Padding: "none"}, n: 4096},
		{name: "cbc pkcs7", p: Params{Key: k, IV: v, Mode: "cbc", Padding: "pkcs7"}, n: 1000},
		{name: "cbc pkcs7 whole blocks", p: Params{Key: k, IV: v, Mode: "cbc", Padding: "pkcs7"}, n: 1024},
		{name: "cbc iv in front", p: Params{Key: k, IV: v, Mode: "cbc", IVPrefix: true, Padding: "pkcs7"}, n: 77},
		{name: "ecb", p: Params{Key: k, Mode: "ecb", Padding: "none"}, n: 160},
		{name: "ecb pkcs7", p: Params{Key: k, Mode: "ecb", Padding: "pkcs7"}, n: 15},
		{name: "another iv in front", p: Params{Key: k, IV: v, Mode: "cbc", IVPrefix: true, Padding: "none"}, n: 64,
			tamper: func(ct []byte) { ct[0] ^= 1 }},
		{name: "broken pad", p: Params{Key: k, IV: v, Mode: "cbc", Padding: "pkcs7"}, n: 40,
			tamper: func(ct []byte) { ct[len(ct)-1] ^= 0xff }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pt := plain(tt.n)
			ct := build(t, tt.p, pt)
			if tt.tamper != nil {
				tt.tamper(ct)
			}
			d, err := Decrypt(tt.p, bytes.NewReader(ct), int64(len(ct)))
			if tt.tamper != nil {
				if err == nil {
					// A tampered pad may still read as some pad: then it must still build back.
					got := make([]byte, d.Size())
					d.ReadAt(got, 0)
					if !bytes.Equal(build(t, tt.p, got), ct) {
						t.Fatal("accepted a framing that does not build back")
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, d.Size())
			if _, err := d.ReadAt(got, 0); err != nil && err != io.EOF {
				t.Fatal(err)
			}
			if !bytes.Equal(got, pt) {
				t.Fatal("decrypted bytes are not the plaintext")
			}
			if !bytes.Equal(build(t, tt.p, got), ct) {
				t.Fatal("decrypted bytes do not build back to the ciphertext")
			}
			// At an offset, as ingest reads it.
			if len(got) > 33 {
				part := make([]byte, 20)
				d.ReadAt(part, 13)
				if !bytes.Equal(part, pt[13:33]) {
					t.Fatal("ReadAt at an offset differs")
				}
			}
		})
	}
}
