package zlib

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"testing"
)

// Each setting's output is pinned by its hash, so an encoder that encodes differently, a
// new zlib release say, fails here rather than in a store whose recipes name the settings;
// and it decodes back to the input. A Deflater, reused, writes the same.
func TestDeflate(t *testing.T) {
	var text bytes.Buffer
	for i := range 20000 {
		fmt.Fprintf(&text, "row %d, tile %d/%d, updated 2605151\n", i, i*7%1000, i*13%1000)
	}
	for _, tt := range []struct {
		p    Params
		want string // sha256 of the output, from zlib 1.3.1; 1.2.12 agrees but at level 0
	}{
		{Default, "d6d8a6a67d36f44f2af34c1f7f8de900265914a18351774504bd737940b359ca"},
		{Params{1, 15, 8, 0}, "19bd2a6013e6a5c110ed8cb898b4cfe18254dbc22a440d4777becb2937288312"},
		{Params{9, 15, 8, 0}, "5f53b3307276712ae777013aaf728b50a262cdc76a6db97e0803884d22333b75"},
		{Params{6, -15, 8, 0}, "a0f673cb712eb6b38f827462930f39e02df091c212c4be2f62c31e8152bfe22d"},
		{Params{6, 15, 9, 0}, "e8a2863918d20d88d40620feb010babe0616d5f8caa72a2476b33293119093f8"},
		{Params{6, 15, 8, 1}, "f56f34284bb927e3fdc96d711076830bf983d3a6090ce906e8bf0cf111360e6b"},
		// 1.2.12 stores in other blocks: 6d56672c330b3313c62c253a6fc9f01b1c5275b3217ddae652158074b19707a6.
		{Params{0, 15, 8, 0}, "b86ae1aa6b96bae9883e15ed6fea2ead5ad0e40f3e5df98c091d41774f997684"},
	} {
		t.Run(fmt.Sprintf("%+v", tt.p), func(t *testing.T) {
			out, err := Deflate(nil, text.Bytes(), tt.p)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(out)
			if got := hex.EncodeToString(sum[:]); got != tt.want {
				t.Errorf("output sha256 %s, want %s", got, tt.want)
			}
			d, err := NewDeflater(tt.p)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			if _, err := d.Deflate(t.Context(), nil, text.Bytes()[:5000]); err != nil {
				t.Fatal(err)
			}
			if again, err := d.Deflate(t.Context(), out[:0:0], text.Bytes()); err != nil || !bytes.Equal(again, out) {
				t.Errorf("a reused Deflater writes otherwise: %v", err)
			}
			// DeflateEach writes what Deflate does, input by input, an empty one included.
			srcs := [][]byte{text.Bytes()[:5000], nil, text.Bytes()}
			var cat, want []byte
			var ends []int64
			for _, b := range srcs {
				cat = append(cat, b...)
				ends = append(ends, int64(len(cat)))
				if want, err = d.Deflate(t.Context(), want, b); err != nil {
					t.Fatal(err)
				}
			}
			each, outs, err := d.DeflateEach([]byte("x"), cat, ends)
			if err != nil || !bytes.Equal(each[1:], want) || outs[len(outs)-1] != int64(len(each)) {
				t.Errorf("DeflateEach writes otherwise: %v", err)
			}
			var r io.Reader
			if tt.p.WindowBits < 0 {
				r = flate.NewReader(bytes.NewReader(out))
			} else if r, err = zlib.NewReader(bytes.NewReader(out)); err != nil {
				t.Fatal(err)
			}
			if back, err := io.ReadAll(r); err != nil || !bytes.Equal(back, text.Bytes()) {
				t.Errorf("does not decode back: %v", err)
			}
			if tt.p.WindowBits < 8 || tt.p.WindowBits > 15 {
				return
			}
			f, err := NewInflater()
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			n := text.Len()
			for _, c := range []struct {
				src    []byte
				max    int
				want   bool
				prefix error // InflatePrefix's, which takes bytes after the stream
			}{
				{out, n, true, nil},
				{out, n - 1, false, ErrNotStream},                   // longer than max
				{out, -1, false, ErrNotStream},                      // a negative max holds nothing
				{append(out[:len(out):len(out)], 0), n, false, nil}, // bytes after it
				{out[:len(out)-1], n, false, ErrShort},              // cut short
				{out[1:], n, false, ErrNotStream},                   // no header
				{out, n, true, nil},                                 // reused after failing
			} {
				back, used, err := f.InflatePrefix([]byte("x"), c.src, c.max)
				if err != c.prefix || err == nil && (used != len(out) || !bytes.Equal(back[1:], text.Bytes())) || string(back) != "x" && err != nil {
					t.Errorf("InflatePrefix(%d of %d bytes, max %d): took %d, %v; want %v", len(c.src), len(out), c.max, used, err, c.prefix)
				}
				back, ok := f.Inflate([]byte("x"), c.src, c.max)
				if ok != c.want || ok && !bytes.Equal(back[1:], text.Bytes()) || string(back[:1]) != "x" {
					t.Errorf("Inflate(%d of %d bytes, max %d): ok %v, want %v", len(c.src), len(out), c.max, ok, c.want)
				}
				// InflateEach agrees, the case between two good streams.
				src := slices.Concat(out, c.src, out)
				ends := []int64{int64(len(out)), int64(len(out) + len(c.src)), int64(len(src))}
				all, outs := f.InflateEach([]byte("x"), src, ends, []int64{int64(n), int64(c.max), int64(n)})
				mid := outs[1] >= 0
				wantAll := slices.Concat([]byte("x"), text.Bytes())
				if mid {
					wantAll = append(wantAll, text.Bytes()...)
				}
				wantAll = append(wantAll, text.Bytes()...)
				if mid != c.want || !bytes.Equal(all, wantAll) || outs[2] != int64(len(all)) {
					t.Errorf("InflateEach(%d of %d bytes, max %d): ok %v, want %v", len(c.src), len(out), c.max, mid, c.want)
				}
			}
		})
	}
}

// Identify finds settings that reproduce a stream zlib made, across chunks, and none for
// another encoder's.
func TestIdentify(t *testing.T) {
	var big bytes.Buffer
	for i := range 60000 { // several chunks
		fmt.Fprintf(&big, "row %d, tile %d/%d, updated 2605151\n", i, i*7%1000, i*13%1000)
	}
	small := big.Bytes()[:3000]
	goFlate := func(b []byte, level int) []byte {
		var out bytes.Buffer
		w, _ := flate.NewWriter(&out, level)
		w.Write(b)
		w.Close()
		return out.Bytes()
	}
	for _, tt := range []struct {
		name   string
		plain  []byte
		stream func() []byte
		found  bool
	}{
		{"zlib -6, raw", big.Bytes(), func() []byte { b, _ := Deflate(nil, big.Bytes(), Params{6, -15, 8, 0}); return b }, true},
		{"zlib -1, raw", big.Bytes(), func() []byte { b, _ := Deflate(nil, big.Bytes(), Params{1, -15, 8, 0}); return b }, true},
		{"zlib -9 memLevel 9, raw", big.Bytes(), func() []byte { b, _ := Deflate(nil, big.Bytes(), Params{9, -15, 9, 0}); return b }, true},
		{"zlib -0, raw", small, func() []byte { b, _ := Deflate(nil, small, Params{0, -15, 8, 0}); return b }, true},
		{"empty", nil, func() []byte { b, _ := Deflate(nil, nil, Params{6, -15, 8, 0}); return b }, true},
		{"Go's flate -6", big.Bytes(), func() []byte { return goFlate(big.Bytes(), 6) }, false},
		{"Go's flate -6, small", small, func() []byte { return goFlate(small, 6) }, false},
		{"truncated", big.Bytes(), func() []byte { b, _ := Deflate(nil, big.Bytes(), Params{6, -15, 8, 0}); return b[:len(b)-1] }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stream := tt.stream()
			p, ok, err := Identify(stream, tt.plain, Candidates(-15))
			if err != nil {
				t.Fatal(err)
			}
			if ok != tt.found {
				t.Fatalf("found %v (%+v), want %v", ok, p, tt.found)
			}
			if ok {
				if out, _ := Deflate(nil, tt.plain, p); !bytes.Equal(out, stream) {
					t.Errorf("%+v does not reproduce the stream", p)
				}
			}
		})
	}
}
