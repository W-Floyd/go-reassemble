package preflate

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"

	izlib "github.com/W-Floyd/go-reassemble/internal/zlib"
)

// A stream rebuilt from any frame on gives the original's bytes from that frame's boundary
// byte, and one frame alone gives exactly the bytes it owns (a byte shared with the next
// frame is the next one's); a stream that is not position-determined is refused past its
// first frame, and rebuilt whole as before.
func TestRebuildFrom(t *testing.T) {
	var text bytes.Buffer
	r := rand.New(rand.NewPCG(3, 4))
	for i := range 40000 {
		fmt.Fprintf(&text, "line %d: %x %s\n", i, r.Uint64()>>r.IntN(64), []string{"alpha", "beta", "gamma"}[r.IntN(3)])
	}
	zlib := func(level int) []byte {
		b, err := izlib.Deflate(nil, text.Bytes(), izlib.Params{Level: level, WindowBits: -15, MemLevel: 8})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	goflate := func(level int) []byte {
		var b bytes.Buffer
		w, _ := flate.NewWriter(&b, level)
		w.Write(text.Bytes())
		w.Close()
		return b.Bytes()
	}
	for _, tt := range []struct {
		name      string
		data      []byte
		resumable bool // position-determined
	}{
		{"zlib -6", zlib(6), true},
		{"zlib -9", zlib(9), true},
		{"zlib -1", zlib(1), false},
		{"go flate default", goflate(flate.DefaultCompression), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var plain bytes.Buffer
			corr, starts, n, err := stream(bytes.NewReader(tt.data), int64(len(tt.data)), 256<<10, &plain, maxFrameCorrections, false)
			if err != nil || n != int64(len(tt.data)) {
				t.Fatalf("analysis: %d of %d bytes: %v", n, len(tt.data), err)
			}
			unaligned := 0
			for _, f := range starts[1:] {
				if f.SkipBits != 0 {
					unaligned++
				}
			}
			if len(starts) < 4 || unaligned == 0 {
				t.Fatalf("%d frames, %d starting mid-byte: want several, and some mid-byte", len(starts), unaligned)
			}
			p := plain.Bytes()
			first := frameRecord(t, corr, starts, 0)
			// end of frame k's plain text, record and owned bytes
			end := func(k int) (int64, int64, int64) {
				if k+1 < len(starts) {
					return starts[k+1].Plain, starts[k+1].Corr, starts[k+1].Byte
				}
				return int64(len(p)), int64(len(corr)), int64(len(tt.data))
			}
			for k, f := range starts {
				lead := p[max(0, f.Plain-40000):f.Plain]
				for _, last := range []int{k, len(starts) - 1} {
					pe, ce, be := end(last)
					var out bytes.Buffer
					_, err := RebuildFrom(first, lead, f, bytes.NewReader(p[f.Plain:pe]), bytes.NewReader(corr[f.Corr:ce]), &out)
					if k > 0 && !tt.resumable {
						if !errors.Is(err, ErrNotResumable) {
							t.Fatalf("frame %d: %v, want ErrNotResumable", k, err)
						}
						continue
					}
					if err != nil {
						t.Fatalf("frames %d-%d: %v", k, last, err)
					}
					if want := tt.data[f.Byte:be]; !bytes.Equal(out.Bytes(), want) {
						t.Fatalf("frames %d-%d (skip %d): %d bytes, want %d of the original", k, last, f.SkipBits, out.Len(), len(want))
					}
				}
			}
		})
	}
}

// frameRecord is frame k's corrections record, without its framing.
func frameRecord(t *testing.T, corr []byte, starts []Frame, k int) []byte {
	t.Helper()
	b := corr[starts[k].Corr:]
	_, a := binary.Uvarint(b)
	clen, c := binary.Uvarint(b[a:])
	if a <= 0 || c <= 0 {
		t.Fatalf("frame %d: bad framing", k)
	}
	return b[a+c : a+c+int(clen)]
}
