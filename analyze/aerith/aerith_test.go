package aerith_test

import (
	"bytes"
	"context"
	"math/rand/v2"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/aerith"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/ops/aerithwrap"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func randBytes(seed uint64, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{byte(seed)}).Read(b)
	return b
}

// container wraps image as a container: the magic, a 6144-byte header, then the
// image in the clear.
func container(image []byte) []byte {
	hdr := make([]byte, aerithwrap.HeaderLen)
	copy(hdr, []byte{0xAA, 0x78, 0x31, 0x18})
	copy(hdr[4:], randBytes(1, aerithwrap.HeaderLen-4)) // encrypted slots, opaque here
	return append(hdr, image...)
}

func TestIngestRebuild(t *testing.T) {
	image := randBytes(2, 4096)
	for _, tt := range []struct {
		name       string
		data       []byte
		decomposed bool // expect an aerithwrap@1 recipe over the image
	}{
		{"out of the box", container(image), true},
		{"wrong magic", append(bytes.Repeat([]byte{0}, aerithwrap.HeaderLen), image...), false},
		{"only a header", container(nil), false},
		{"too small", container(make([]byte, 16)), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			ar := reassemble.New(st, builtin.Registry(), reassemble.WithLog(t.Logf))
			defer func() { ar.Close() }()
			ctx := context.Background()
			d, err := ar.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "update.lgu"})
			if err != nil {
				t.Fatal(err)
			}
			rs, err := st.Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			wrapped := false
			for _, r := range rs {
				wrapped = wrapped || r.Op == aerithwrap.ID.String()
			}
			if wrapped != tt.decomposed {
				t.Fatalf("aerithwrap@1 recipe = %v, want %v", wrapped, tt.decomposed)
			}
			l := reassemble.ListMembers(rs)
			if (l != nil) != tt.decomposed {
				t.Fatalf("listed: %+v, want %v", l, tt.decomposed)
			}
			if l != nil {
				if len(l.Members) != 1 || l.Members[0].Name != aerith.Image || l.Members[0].Member != reassemble.DefaultHash.Sum(image) {
					t.Fatalf("lists %+v, want the image as %s", l.Members, aerith.Image)
				}
			}
			// Either way, it rebuilds byte-for-byte.
			var got bytes.Buffer
			if err := ar.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Fatalf("rebuilt %d bytes, want %d (%v)", got.Len(), len(tt.data), err)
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
