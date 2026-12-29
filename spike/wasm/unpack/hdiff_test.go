//go:build !js

package main

import (
	"bufio"
	"bytes"
	"context"
	"math/rand/v2"
	"testing"

	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
)

// The Go patcher gives what was diffed, and refuses a damaged patch or gives other bytes, but
// neither panics nor runs past the target.
func TestPatch(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	random := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	base := random(1 << 20)
	scattered := bytes.Clone(base)
	for range 5000 {
		scattered[r.IntN(len(scattered))] += byte(r.Uint32())
	}
	shifted := bytes.Clone(base)
	for i := 0; i < len(shifted); i += 16 { // addresses moved: many short differences
		shifted[i] += 7
	}
	for _, c := range []struct {
		name     string
		old, new []byte
	}{
		{"same", base, base},
		{"scattered", base, scattered},
		{"shifted", base, shifted},
		{"moved", base, append(append(append(random(100), base[700000:]...), random(5000)...), base[:600000]...)},
		{"unrelated", base, random(300000)},
		{"compressible", base, bytes.Repeat([]byte("abcdefg"), 90000)},
		{"empty new", base, nil},
		{"empty old", nil, base[:1000]},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := hdiffpatch.Diff(c.old, c.new, 2)
			if err != nil {
				t.Fatal(err)
			}
			apply := func(p []byte) ([]byte, error) {
				var out bytes.Buffer
				err := patch(context.Background(), bytes.NewReader(c.old), int64(len(c.old)), bufio.NewReader(bytes.NewReader(p)), int64(len(c.new)), &out)
				return out.Bytes(), err
			}
			got, err := apply(p)
			if err != nil || !bytes.Equal(got, c.new) {
				t.Fatalf("%d bytes, want %d; %v", len(got), len(c.new), err)
			}
			for i := range 200 {
				bad := bytes.Clone(p)
				if i%4 == 0 {
					bad = bad[:r.IntN(len(bad))]
				} else {
					bad[r.IntN(min(len(bad), 200))] ^= byte(1 + r.IntN(255))
				}
				if got, _ := apply(bad); len(got) > len(c.new) {
					t.Fatalf("damaged patch gave %d bytes, over %d", len(got), len(c.new))
				}
			}
		})
	}
}
