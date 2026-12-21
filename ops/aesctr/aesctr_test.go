package aesctr

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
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

// encrypt is aes-ctr@1's output, from crypto/cipher's CTR run from the keystream's start.
func encrypt(key, iv []byte, offset int64, plain []byte) []byte {
	blk, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	b := append(make([]byte, offset), plain...)
	cipher.NewCTR(blk, iv).XORKeyStream(b, b)
	return b[offset:]
}

// TestInverse checks the op's whole and ranged builds against crypto/cipher's CTR framed by a
// head and tail, and that what Decrypt reads is the plaintext and builds back to the container.
func TestInverse(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	rnd := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	key16, key32, iv := rnd(16), rnd(32), rnd(16)
	wrap := bytes.Repeat([]byte{0xff}, 16)
	wrap[15] = 0xfe
	key24 := rnd(24)
	tests := []struct {
		name       string
		key, iv    []byte
		offset     int64
		n          int
		head, tail int64
	}{
		{"aes-128", key16, iv, 0, 1000, 0, 0},
		{"aes-192", key24, iv, 0, 100, 0, 0},
		{"aes-256", key32, iv, 0, 4096, 0, 0},
		{"offset mid-block", key32, iv, 37, 333, 0, 0},
		{"offset past blocks", key16, iv, 1 << 20, 64, 0, 0},
		// The counter passes 2^128 - 1 and wraps to 0.
		{"counter wraps", key16, wrap, 5, 100, 0, 0},
		{"empty", key16, iv, 0, 0, 0, 0},
		// As an encrypted container lays out: a head of magic, salt and MAC, a tail of
		// trailer and signature.
		{"framed", key16, iv, 0, 5000, 72, 264},
		{"head only", key16, iv, 0, 50, 3, 0},
		{"tail only", key16, iv, 9, 50, 0, 17},
		{"framed, empty body", key16, iv, 0, 0, 72, 264},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := Params{Key: hex.EncodeToString(tt.key), IV: hex.EncodeToString(tt.iv), Offset: tt.offset, Head: tt.head, Tail: tt.tail}
			raw, _ := json.Marshal(p)
			pt, frame := rnd(tt.n), rnd(int(tt.head+tt.tail))
			ct := append(append(bytes.Clone(frame[:tt.head]), encrypt(tt.key, tt.iv, tt.offset, pt)...), frame[tt.head:]...)
			size := int64(len(ct))
			ins := []reassemble.Input{input(pt)}
			if tt.head+tt.tail > 0 {
				ins = append(ins, input(frame))
			}
			if err := (Op{}).Check(raw, sizes(ins), size); err != nil {
				t.Fatal(err)
			}
			var whole bytes.Buffer
			if err := (Op{}).Build(context.Background(), nil, raw, ins, size, &whole); err != nil || !bytes.Equal(whole.Bytes(), ct) {
				t.Fatalf("build: %v", err)
			}
			edges := []int64{0, 1, 15, 16, 17, 63, 64, 65, size / 2, size - 17, size - 16, size - 1}
			for _, e := range []int64{tt.head, size - tt.tail} {
				edges = append(edges, e-1, e, e+1)
			}
			for _, off := range edges {
				for _, n := range []int64{1, 16, 33, 200, size} {
					if off < 0 || off >= size {
						continue
					}
					var got bytes.Buffer
					if err := (Op{}).BuildRange(context.Background(), nil, raw, ins, size, off, n, &got); err != nil {
						t.Fatalf("range [%d, +%d): %v", off, n, err)
					}
					if want := ct[off:min(off+n, size)]; !bytes.Equal(got.Bytes(), want) {
						t.Fatalf("range [%d, +%d): not the ciphertext's", off, n)
					}
				}
			}
			d, err := Decrypt(p, bytes.NewReader(ct), size)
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
			if head, tail, err := (Op{}).Framed(raw); err != nil || head != tt.head || tail != tt.tail {
				t.Fatalf("framed: %d, %d, %v", head, tail, err)
			}
			if len(pt) > 33 {
				part := make([]byte, 20)
				d.ReadAt(part, 13)
				if !bytes.Equal(part, pt[13:33]) {
					t.Fatal("ReadAt at an offset differs")
				}
			}
		})
	}
	if _, err := Decrypt(Params{Key: hex.EncodeToString(key16), IV: hex.EncodeToString(iv), Head: 8, Tail: 8}, bytes.NewReader(nil), 15); err == nil {
		t.Error("decrypted 15 bytes as a 16-byte frame")
	}
	for _, bad := range []Params{
		{Key: hex.EncodeToString(key16), IV: "00"},
		{Key: "abc", IV: hex.EncodeToString(iv)},
		{Key: hex.EncodeToString(key16[:15]), IV: hex.EncodeToString(iv)},
		{Key: hex.EncodeToString(key16), IV: hex.EncodeToString(iv), Offset: -1},
		{Key: hex.EncodeToString(key16), IV: hex.EncodeToString(iv), Head: -1},
	} {
		raw, _ := json.Marshal(bad)
		if err := (Op{}).Check(raw, []int64{1}, 1); err == nil {
			t.Errorf("%+v: checked", bad)
		}
	}
	raw, _ := json.Marshal(Params{Key: hex.EncodeToString(key16), IV: hex.EncodeToString(iv)})
	if err := (Op{}).Check(raw, []int64{2}, 1); err == nil {
		t.Error("an output of another size checked")
	}
	raw, _ = json.Marshal(Params{Key: hex.EncodeToString(key16), IV: hex.EncodeToString(iv), Head: 2, Tail: 2})
	for _, in := range [][]int64{{4}, {4, 3}} {
		if err := (Op{}).Check(raw, in, 8); err == nil {
			t.Errorf("framed, inputs %v checked", in)
		}
	}
}
