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

// inputs are an op's inputs for plain under p: with checkpoints taken from ct if p has them.
func inputs(p Params, plain, ct []byte) []reassemble.Input {
	in := []reassemble.Input{input(plain)}
	if p.Checkpoint > 0 {
		pre := int64(0)
		if p.IVPrefix {
			pre = 16
		}
		var cps []byte
		for k := int64(1); k <= p.Checkpoints(int64(len(ct))-pre); k++ {
			at := pre + k*p.Checkpoint
			cps = append(cps, ct[at-16:at]...)
		}
		in = append(in, input(cps))
	}
	return in
}

func build(t *testing.T, p Params, plain []byte) []byte {
	t.Helper()
	nocp := p
	nocp.Checkpoint = 0
	raw, _ := json.Marshal(nocp)
	var out bytes.Buffer
	if err := (Op{}).Build(context.Background(), nil, raw, []reassemble.Input{input(plain)}, p.OutputSize(int64(len(plain))), &out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// checkRanges checks p's whole build with its inputs, ranges of it on and across block and
// checkpoint edges against ct, and that a wrong checkpoint fails a whole build.
func checkRanges(t *testing.T, p Params, plain, ct []byte) {
	t.Helper()
	raw, _ := json.Marshal(p)
	ins := inputs(p, plain, ct)
	size := int64(len(ct))
	if err := (Op{}).Check(raw, sizes(ins), size); err != nil {
		t.Fatal(err)
	}
	var whole bytes.Buffer
	if err := (Op{}).Build(context.Background(), nil, raw, ins, size, &whole); err != nil || !bytes.Equal(whole.Bytes(), ct) {
		t.Fatalf("build with its inputs: %v", err)
	}
	for _, off := range []int64{0, 1, 15, 16, 17, 63, 64, 65, size / 2, size - 17, size - 16, size - 1} {
		for _, n := range []int64{1, 16, 33, 200, size} {
			if off < 0 || off >= size {
				continue
			}
			var got bytes.Buffer
			if err := (Op{}).BuildRange(context.Background(), nil, raw, ins, size, off, n, &got); err != nil {
				t.Fatalf("range [%d, +%d): %v", off, n, err)
			}
			if want := ct[off:min(off+n, size)]; !bytes.Equal(got.Bytes(), want) {
				t.Fatalf("range [%d, +%d): %d bytes, not the ciphertext's", off, n, got.Len())
			}
		}
	}
	if len(ins) == 2 && ins[1].Size() > 0 {
		cps := bytes.Clone(ins[1].(input))
		cps[len(cps)-1] ^= 1
		ins[1] = input(cps)
		if err := (Op{}).Build(context.Background(), nil, raw, ins, size, io.Discard); err == nil {
			t.Fatal("built past a wrong checkpoint")
		}
	}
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
		{name: "cbc pkcs7, checkpoints", p: Params{Key: k, IV: v, Mode: "cbc", Padding: "pkcs7", Checkpoint: 64}, n: 1000},
		{name: "cbc, checkpoints, the last at the end", p: Params{Key: k, IV: v, Mode: "cbc", Padding: "none", Checkpoint: 64}, n: 1024},
		{name: "cbc iv in front, checkpoints", p: Params{Key: k, IV: v, Mode: "cbc", IVPrefix: true, Padding: "pkcs7", Checkpoint: 48}, n: 300},
		{name: "cbc, checkpoints, fewer than one", p: Params{Key: k, IV: v, Mode: "cbc", Padding: "pkcs7", Checkpoint: 4096}, n: 100},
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
			checkRanges(t, tt.p, pt, ct)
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
