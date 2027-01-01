package aerith_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/aerith"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/ops/aerithhdr"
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

// encHeader is a header whose slots decrypt under passwords, in slot order, to plains.
func encHeader(t *testing.T) (data []byte, passwords []string, plains [][]byte) {
	pw0, pt0, ct0 := magicSlot0(t)
	data, passwords, plains = ct0, []string{pw0}, [][]byte{pt0}
	for j := 1; j < aerithhdr.Slots; j++ {
		pw := fmt.Sprintf("%02dPLANET", j) // only the first half is in the key
		pt := slot(fmt.Sprintf("SLOT%02d version=1", j), uint64(300+j))
		ct := bytes.Clone(pt)
		if err := aerithhdr.Crypt(pw, ct); err != nil {
			t.Fatal(err)
		}
		data, passwords, plains = append(data, ct...), append(passwords, pw), append(plains, pt)
	}
	return data, passwords, plains
}

// container is header, a disk of one partition, and the program that writes it, as
// analyze/mbrpack takes them.
func container(header []byte) []byte {
	le := binary.LittleEndian
	table := make([]byte, 512)
	table[446+4] = 0xb
	le.PutUint32(table[446+8:], 1)
	le.PutUint32(table[446+12:], 8)
	table[510], table[511] = 0x55, 0xaa
	exe := make([]byte, 128)
	copy(exe, "MZ")
	exe[60] = 64
	copy(exe[64:], "PE\x00\x00\x64\x86\x01")
	le.PutUint32(exe[88+16:], 1000)
	le.PutUint32(exe[88+20:], 128)
	return slices.Concat(header, table, randBytes(2, 8*512), randBytes(3, 544), exe, randBytes(4, 1000+32))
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

// TestDecrypt: the header is decrypted by the ingest or the rescan that has all its passwords,
// and left whole until then.
func TestDecrypt(t *testing.T) {
	header, passwords, plains := encHeader(t)
	wrong := []string{"nope", "nada"}
	for _, tt := range []struct {
		name           string
		data           []byte
		ingest, rescan []string
		want           bool
	}{
		{"with passwords", header, passwords, nil, true},
		{"without", header, nil, nil, false},
		{"wrong ones", header, wrong, nil, false},
		{"one missing", header, passwords[:11], nil, false},
		{"later", header, nil, passwords, true},
		{"later, after wrong ones", header, wrong, passwords, true},
		{"later, the one missing", header, passwords[:11], passwords, true},
		{"later, wrong ones", header, nil, wrong, false},
		{"in a container", container(header), passwords, nil, true},
		{"in a container, without", container(header), nil, nil, false},
		{"in a container, later", container(header), nil, passwords, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			ctx := context.Background()
			ar := reassemble.New(st, registry(t, tt.ingest), reassemble.WithLog(t.Logf))
			defer func() { ar.Close() }()
			d, err := ar.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "update.lgu"})
			if err != nil {
				t.Fatal(err)
			}
			if tt.rescan != nil {
				ar.Close()
				ar = reassemble.New(st, registry(t, tt.rescan), reassemble.WithLog(t.Logf))
				if _, err := ar.Rescan(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if len(tt.data) > len(header) {
				rs, err := st.Recipes(d.ID)
				if err != nil {
					t.Fatal(err)
				}
				if l := reassemble.ListMembers(rs); l == nil || len(l.Members) != 3 || l.Members[0].Name != "header.bin" || l.Members[0].Member != reassemble.DefaultHash.Sum(header) {
					t.Fatalf("container lists %+v", l)
				}
			}
			rs, err := st.Recipes(reassemble.DefaultHash.Sum(header))
			if err != nil {
				t.Fatal(err)
			}
			if !tt.want {
				if len(rs) != 0 {
					t.Errorf("header has recipes %+v", rs)
				}
			} else {
				if len(rs) != 1 || rs[0].Op != "aerithhdr@1" {
					t.Fatalf("header has recipes %+v", rs)
				}
				l := reassemble.ListMembers(rs)
				if l == nil || len(l.Members) != 12 {
					t.Fatalf("header lists %+v", l)
				}
				for j, m := range l.Members {
					if m.Name != fmt.Sprintf("slot%02d", j) || m.Member != reassemble.DefaultHash.Sum(plains[j]) {
						t.Errorf("slot %d is listed as %+v", j, m)
					}
				}
			}
			var buf bytes.Buffer
			if err := ar.Build(ctx, d.ID, &buf); err != nil || !bytes.Equal(buf.Bytes(), tt.data) {
				t.Fatalf("rebuilt %d bytes, want %d (%v)", buf.Len(), len(tt.data), err)
			}
		})
	}
}

func TestSniff(t *testing.T) {
	for _, tt := range []struct {
		name string
		head string
		size int64
		want bool
	}{
		{"magic", "\xAA\x78\x31\x18....", 6144, true},
		{"wrong magic", "PK\x03\x04", 6144, false},
		{"a byte short", "\xAA\x78\x31\x18....", 6143, false},
		{"a whole container", "\xAA\x78\x31\x18....", 6145, false},
		{"short head", "\xAA\x78", 6144, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := (aerith.Analyzer{}).Sniff([]byte(tt.head), tt.size, reassemble.Hint{}); got != tt.want {
				t.Errorf("Sniff = %v, want %v", got, tt.want)
			}
		})
	}
}
