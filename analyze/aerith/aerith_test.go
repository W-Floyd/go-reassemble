package aerith_test

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/aerith"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/ops/aerithhdr"
	"github.com/W-Floyd/go-reassemble/ops/aerithwrap"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

var magic = []byte{0xAA, 0x78, 0x31, 0x18}

func randBytes(seed uint64, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{byte(seed)}).Read(b)
	return b
}

// slot is a 512-byte plaintext record: a printable field, a NUL, then a random
// tail (what the encrypted leftover decrypts to).
func slot(field string, tail uint64) []byte {
	pt := make([]byte, aerithhdr.SlotLen)
	copy(pt, field+"\x00")
	copy(pt[64:], randBytes(tail, aerithhdr.SlotLen-64))
	return pt
}

// magicSlot0 finds a password whose keystream turns the four magic bytes into a
// printable plaintext, so slot 0 carries the magic and still decrypts to a
// record — the property a real container's first slot has. It returns the
// password, the plaintext and the ciphertext (whose first four bytes are magic).
func magicSlot0(t *testing.T) (pw string, pt, ct []byte) {
	t.Helper()
	for i := 0; ; i++ {
		pw = fmt.Sprintf("OSKEY%d", i)
		lead := bytes.Clone(magic)
		if err := aerithhdr.Crypt(pw, lead); err != nil { // lead = magic ^ keystream = plaintext[:4]
			t.Fatal(err)
		}
		printable := true
		for _, c := range lead {
			printable = printable && c >= 0x20 && c < 0x7f
		}
		if !printable {
			continue
		}
		pt = slot("OS version=1.0.0", 200)
		copy(pt, lead) // the four forced bytes, then the record
		ct = bytes.Clone(pt)
		if err := aerithhdr.Crypt(pw, ct); err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(ct[:4], magic) {
			return pw, pt, ct
		}
	}
}

// encContainer builds a container whose twelve slots decrypt under passwords, the
// first carrying the magic, then image in the clear. It returns the bytes and the
// passwords in slot order.
func encContainer(t *testing.T, image []byte) (data []byte, passwords []string) {
	pw0, _, ct0 := magicSlot0(t)
	passwords = append(passwords, pw0)
	data = append(data, ct0...)
	for j := 1; j < aerithhdr.Slots; j++ {
		pw := fmt.Sprintf("PLANET%02d", j)
		passwords = append(passwords, pw)
		ct := slot(fmt.Sprintf("SLOT%02d version=1", j), uint64(300+j))
		if err := aerithhdr.Crypt(pw, ct); err != nil {
			t.Fatal(err)
		}
		data = append(data, ct...)
	}
	return append(data, image...), passwords
}

func registry(t *testing.T, passwords []string) *reassemble.Registry {
	reg := builtin.Registry()
	if passwords != nil {
		if err := reg.ReplaceAnalyzer(aerith.New(passwords)); err != nil {
			t.Fatal(err)
		}
	}
	return reg
}

// TestDecryptRebuild: with the passwords the header decrypts into twelve slot
// children rebuilt by aerithhdr@1; without them it stays opaque under
// aerithwrap@1. Either way the container rebuilds byte-for-byte.
func TestDecryptRebuild(t *testing.T) {
	image := randBytes(2, 4096)
	data, passwords := encContainer(t, image)
	for _, tt := range []struct {
		name      string
		passwords []string
		op        reassemble.OpID
	}{
		{"with passwords", passwords, aerithhdr.ID},
		{"without passwords", nil, aerithwrap.ID},
		{"wrong passwords", []string{"nope", "nada"}, aerithwrap.ID},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			ar := reassemble.New(st, registry(t, tt.passwords), reassemble.WithLog(t.Logf))
			defer func() { ar.Close() }()
			ctx := context.Background()
			d, err := ar.Ingest(ctx, bytes.NewReader(data), reassemble.Hint{Path: "update.lgu"})
			if err != nil {
				t.Fatal(err)
			}
			rs, err := st.Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, r := range rs {
				got = got || r.Op == tt.op.String()
			}
			if !got {
				t.Fatalf("no %s recipe among %d", tt.op, len(rs))
			}
			// The image is the one listed member, decrypted or not.
			l := reassemble.ListMembers(rs)
			if l == nil || len(l.Members) != 1 || l.Members[0].Name != aerith.Image || l.Members[0].Member != reassemble.DefaultHash.Sum(image) {
				t.Fatalf("lists %+v, want the image as %s", l, aerith.Image)
			}
			var buf bytes.Buffer
			if err := ar.Build(ctx, d.ID, &buf); err != nil || !bytes.Equal(buf.Bytes(), data) {
				t.Fatalf("rebuilt %d bytes, want %d (%v)", buf.Len(), len(data), err)
			}
		})
	}
}

func TestSniff(t *testing.T) {
	big := int64(aerithwrap.HeaderLen + 4096)
	for _, tt := range []struct {
		name string
		head string
		size int64
		want bool
	}{
		{"magic", "\xAA\x78\x31\x18....", big, true},
		{"wrong magic", "PK\x03\x04", big, false},
		{"too small", "\xAA\x78\x31\x18....", aerithwrap.HeaderLen + 4, false},
		{"short head", "\xAA\x78", big, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := (aerith.Analyzer{}).Sniff([]byte(tt.head), tt.size, reassemble.Hint{}); got != tt.want {
				t.Errorf("Sniff = %v, want %v", got, tt.want)
			}
		})
	}
}
