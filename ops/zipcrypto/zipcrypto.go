// Package zipcrypto is the zipcrypto@1 op: its input encrypted with zip's traditional
// PKWARE cipher, as an encrypted zip member's data is. inputs: [plaintext]; params:
//
//	{"password": string, "header": hex}
//
// header is the 12 bytes in front of the data, decrypted: random bytes and a check byte,
// which the cipher needs to reproduce the member's. The password is in the recipe: stores
// are trusted. The cipher is fixed by PKWARE's APPNOTE, so this version needs no pinned
// implementation.
package zipcrypto

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "zipcrypto", Version: 1}

// HeaderLen is the bytes in front of an encrypted member's data.
const HeaderLen = 12

type Params struct {
	Password string `json:"password"`
	Header   string `json:"header"`
}

// Keys is the cipher's state.
type Keys struct{ k0, k1, k2 uint32 }

func NewKeys(password []byte) Keys {
	k := Keys{0x12345678, 0x23456789, 0x34567890}
	for _, c := range password {
		k.update(c)
	}
	return k
}

var crcTable = crc32.MakeTable(crc32.IEEE)

// crcStep is one CRC-32 step without crc32.Update's inversions, which the cipher omits.
func crcStep(crc uint32, b byte) uint32 { return crcTable[byte(crc)^b] ^ (crc >> 8) }

func (k *Keys) update(c byte) {
	k.k0 = crcStep(k.k0, c)
	k.k1 = (k.k1+(k.k0&0xff))*134775813 + 1
	k.k2 = crcStep(k.k2, byte(k.k1>>24))
}

func (k *Keys) stream() byte {
	t := k.k2 | 2
	return byte((t * (t ^ 1)) >> 8)
}

// Decrypt decrypts b in place.
func (k *Keys) Decrypt(b []byte) {
	for i, c := range b {
		b[i] = c ^ k.stream()
		k.update(b[i])
	}
}

// Encrypt encrypts b in place.
func (k *Keys) Encrypt(b []byte) {
	for i, p := range b {
		b[i] = p ^ k.stream()
		k.update(p)
	}
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Encrypted again (zip password)"
}

func (Op) Encodes()                   {}
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 300e6} }

// Keyed: params hold the password.
func (Op) Keyed() {}

func parse(params json.RawMessage) (Params, []byte, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, nil, err
	}
	hdr, err := hex.DecodeString(p.Header)
	if err != nil {
		return p, nil, fmt.Errorf("header: %w", err)
	}
	if len(hdr) != HeaderLen {
		return p, nil, fmt.Errorf("header is %d bytes, not %d", len(hdr), HeaderLen)
	}
	return p, hdr, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, _, err := parse(params); err != nil {
		return err
	}
	if len(inputs) != 1 {
		return fmt.Errorf("want one input, got %d", len(inputs))
	}
	if inputs[0]+HeaderLen != size {
		return fmt.Errorf("%d bytes encrypt to %d, not %d", inputs[0], inputs[0]+HeaderLen, size)
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, hdr, err := parse(params)
	if err != nil {
		return err
	}
	n := inputs[0].Size()
	if n+HeaderLen != size {
		return fmt.Errorf("%d bytes encrypt to %d, not %d", n, n+HeaderLen, size)
	}
	r, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer r.Close()
	k := NewKeys([]byte(p.Password))
	k.Encrypt(hdr)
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
		k.Encrypt(buf[:m])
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

// DecryptEach decrypts src with each of keys in turn into dst, one slice of len(src) each:
// keys eight at a time in one loop, as each key is a chain of dependent steps a byte, which
// one alone leaves the core waiting on.
func DecryptEach(keys []Keys, src []byte, dst [][]byte) {
	i := 0
	for ; i+8 <= len(keys); i += 8 {
		k := (*[8]Keys)(keys[i : i+8])
		d := dst[i : i+8]
		for j, x := range src {
			p0, p1, p2, p3 := x^k[0].stream(), x^k[1].stream(), x^k[2].stream(), x^k[3].stream()
			p4, p5, p6, p7 := x^k[4].stream(), x^k[5].stream(), x^k[6].stream(), x^k[7].stream()
			d[0][j], d[1][j], d[2][j], d[3][j], d[4][j], d[5][j], d[6][j], d[7][j] = p0, p1, p2, p3, p4, p5, p6, p7
			k[0].update(p0)
			k[1].update(p1)
			k[2].update(p2)
			k[3].update(p3)
			k[4].update(p4)
			k[5].update(p5)
			k[6].update(p6)
			k[7].update(p7)
		}
	}
	for ; i < len(keys); i++ {
		copy(dst[i], src)
		keys[i].Decrypt(dst[i][:len(src)])
	}
}
