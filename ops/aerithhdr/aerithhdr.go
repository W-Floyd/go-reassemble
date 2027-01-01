// Package aerithhdr is the aerithhdr@1 op: the header of an aerith update container
// rebuilt from its decrypted slots. inputs: [slot0 … slot11]; params:
//
//	{"passwords": [twelve strings]}
//
// The 6144-byte header is twelve 512-byte slots, each an independent RC4 stream
// keyed from a password. Build re-encrypts each decrypted slot under its
// password and writes the twelve in order. The passwords are kept in the recipe
// (Keyed, out of listings), so a rebuild needs no secrets directory; a rebuild
// on its own cannot confirm them, since re-encrypting any decryption returns the
// same bytes.
//
// DeriveKey reproduces the device updater's key derivation: the MD5 of the first
// len(password) BYTES of the UTF-16LE password. The updater passes the character
// count to a byte-oriented hash call, so only the first ceil(len/2) characters
// (each followed by a NUL) are hashed — a quirk, reproduced here exactly.
package aerithhdr

import (
	"context"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"unicode/utf16"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "aerithhdr", Version: 1}

// SlotLen is one encrypted header record; Slots is how many make the header;
// HeaderLen is the whole header, 0x1800 in every known container.
const (
	SlotLen   = 0x200
	Slots     = 12
	HeaderLen = SlotLen * Slots
)

type Params struct {
	Passwords []string `json:"passwords"`
}

// DeriveKey is the per-slot key for password pw: MD5 of the first len(pw) bytes
// of its UTF-16LE encoding (the character-count-as-byte-count quirk).
func DeriveKey(pw string) []byte {
	u := utf16.Encode([]rune(pw))
	wide := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(wide[2*i:], c)
	}
	sum := md5.Sum(wide[:len(u)]) // len(u) bytes, not 2*len(u)
	return sum[:]
}

// Crypt applies the RC4 keystream of DeriveKey(pw) to buf in place. RC4 is
// symmetric, so this both decrypts a slot and, on rebuild, re-encrypts it.
func Crypt(pw string, buf []byte) error {
	c, err := rc4.NewCipher(DeriveKey(pw))
	if err != nil {
		return err
	}
	c.XORKeyStream(buf, buf)
	return nil
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string { return "Encrypted again (aerith header)" }

func (Op) Encodes()                   {}
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 2e9} }

// Keyed: params hold the passwords.
func (Op) Keyed() {}

func parse(params json.RawMessage) (Params, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return p, err
	}
	if len(p.Passwords) != Slots {
		return p, fmt.Errorf("want %d passwords, got %d", Slots, len(p.Passwords))
	}
	return p, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, err := parse(params); err != nil {
		return err
	}
	if len(inputs) != Slots {
		return fmt.Errorf("want %d inputs, got %d", Slots, len(inputs))
	}
	for i, n := range inputs {
		if n != SlotLen {
			return fmt.Errorf("slot %d is %d bytes, not %d", i, n, SlotLen)
		}
	}
	if size != HeaderLen {
		return fmt.Errorf("the header is %d bytes, not %d", HeaderLen, size)
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	slot := make([]byte, SlotLen)
	for j, in := range inputs {
		if err := ctx.Err(); err != nil {
			return err
		}
		r, err := in.Open()
		if err != nil {
			return err
		}
		_, err = io.ReadFull(r, slot)
		r.Close()
		if err != nil {
			return fmt.Errorf("slot %d: %w", j, err)
		}
		if err := Crypt(p.Passwords[j], slot); err != nil {
			return err
		}
		if _, err := w.Write(slot); err != nil {
			return err
		}
	}
	return nil
}
