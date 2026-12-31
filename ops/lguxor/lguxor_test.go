package lguxor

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

func randBytes(seed uint64, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{byte(seed)}).Read(b)
	return b
}

func params(t *testing.T, hdr, pad []byte) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(Params{Header: hex.EncodeToString(hdr), Pad: hex.EncodeToString(pad)})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// want is the container hdr + payload XOR'd with pad, computed independently of
// the op (a literal expectation, not Build's own output).
func want(hdr, pad, payload []byte) []byte {
	out := append([]byte(nil), hdr...)
	for i, b := range payload {
		out = append(out, b^pad[i%PadLen])
	}
	return out
}

func TestBuildRoundTrips(t *testing.T) {
	hdr := append([]byte("LGU0"), randBytes(1, HeaderLen-4)...)
	pad := randBytes(2, PadLen)
	for _, n := range []int{0, 1, PadLen - 1, PadLen, PadLen + 7, 1 << 20, 1<<20 + 13} {
		payload := randBytes(3, n)
		var got bytes.Buffer
		size := int64(HeaderLen + n)
		if err := (Op{}).Build(context.Background(), nil, params(t, hdr, pad), []reassemble.Input{input(payload)}, size, &got); err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if w := want(hdr, pad, payload); !bytes.Equal(got.Bytes(), w) {
			t.Fatalf("n=%d: built %d bytes, want %d", n, got.Len(), len(w))
		}
	}
}

func TestCheckRejects(t *testing.T) {
	hdr, pad := make([]byte, HeaderLen), make([]byte, PadLen)
	ok := params(t, hdr, pad)
	for _, tt := range []struct {
		name   string
		params json.RawMessage
		inputs []int64
		size   int64
	}{
		{"short header", params(t, hdr[:HeaderLen-1], pad), []int64{10}, HeaderLen + 10},
		{"short pad", params(t, hdr, pad[:PadLen-1]), []int64{10}, HeaderLen + 10},
		{"non-hex pad", json.RawMessage(`{"header":"` + hex.EncodeToString(hdr) + `","pad":"zz"}`), []int64{10}, HeaderLen + 10},
		{"two inputs", ok, []int64{10, 3}, HeaderLen + 10},
		{"no inputs", ok, nil, HeaderLen},
		{"size not header+input", ok, []int64{10}, HeaderLen + 9},
		{"size omits header", ok, []int64{10}, 10},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := (Op{}).Check(tt.params, tt.inputs, tt.size); err == nil {
				t.Error("accepted bad params/sizes")
			}
		})
	}
	if err := (Op{}).Check(ok, []int64{10}, HeaderLen+10); err != nil {
		t.Errorf("rejected a valid call: %v", err)
	}
}
