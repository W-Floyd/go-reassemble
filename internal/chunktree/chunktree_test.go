package chunktree

import (
	"bytes"
	"crypto/sha256"
	"math/rand/v2"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/zeebo/blake3"
)

// TestHasher checks the identity hash against the reference implementations, and every
// leaf of the table against its group, for sizes around the chunk and group edges, written
// in random pieces.
func TestHasher(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	G := GroupSize
	for _, size := range []int{0, 1, 1023, 1024, 1025, 16 << 10, G - 1, G, G + 1, 2 * G, 3*G - 7, 5 * G, 8*G + 1023, 17*G + 1} {
		b := make([]byte, size)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		for _, c := range []struct {
			blake3, wide bool
		}{{true, false}, {true, true}, {false, false}} {
			h := New(c.blake3, c.wide)
			h.Write(b)
			h.Reset()
			saved := r.IntN(size + 1) // written before its state goes to another hasher
			for p := b; len(p) > 0; {
				k := min(len(p), 1+r.IntN(3*G/2))
				h.Write(p[:k])
				if p = p[k:]; size-len(p) >= saved && saved >= 0 {
					state, err := h.MarshalBinary()
					if err != nil {
						t.Fatal(err)
					}
					h, saved = New(c.blake3, c.wide), -1
					if err := h.UnmarshalBinary(state); err != nil {
						t.Fatalf("size %d %+v: %v", size, c, err)
					}
				}
			}
			want := sha256.Sum256(b)
			if c.blake3 {
				want = blake3.Sum256(b)
			}
			if got := h.Sum(nil); !bytes.Equal(got, want[:]) || !bytes.Equal(h.Sum(nil), got) {
				t.Errorf("size %d %+v: sum %x, want %x", size, c, got, want)
			}
			tb := h.Table()
			if (tb == nil) != (Groups(int64(size)) < 2) {
				t.Fatalf("size %d %+v: table of %d bytes", size, c, len(tb))
			}
			if tb == nil {
				continue
			}
			leaves, err := Parse(tb, int64(size), c.blake3, want)
			if err != nil {
				t.Fatalf("size %d %+v: %v", size, c, err)
			}
			for i, l := range leaves {
				if l != Leaf(c.blake3, b[i*G:min(size, (i+1)*G)], uint64(i)) {
					t.Errorf("size %d %+v: leaf %d wrong", size, c, i)
				}
			}
			if c.blake3 {
				tb[1] ^= 1
				if _, err := Parse(tb, int64(size), true, want); err == nil {
					t.Errorf("size %d: a changed leaf passed", size)
				}
			}
		}
	}
}

var sink []byte

func benchmark(b *testing.B, h interface {
	Write([]byte) (int, error)
	Sum([]byte) []byte
}, reset func()) {
	p := make([]byte, 64<<20)
	b.SetBytes(int64(len(p)))
	for b.Loop() {
		reset()
		h.Write(p)
		sink = h.Sum(nil)
	}
}

func BenchmarkZeebo(b *testing.B) {
	h := blake3.New()
	benchmark(b, h, h.Reset)
}

func BenchmarkHasher(b *testing.B) {
	h := New(true, false)
	benchmark(b, h, h.Reset)
}

func BenchmarkHasherWide(b *testing.B) {
	h := New(true, true)
	benchmark(b, h, h.Reset)
}

// BenchmarkHasherWideBusy is with two others wanting each core.
func BenchmarkHasherWideBusy(b *testing.B) {
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 2 * runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for p := make([]byte, 1<<20); !stop.Load(); {
				sha256.Sum256(p)
			}
		})
	}
	h := New(true, true)
	p := make([]byte, 256<<10)
	b.SetBytes(2 << 30) // as large as those hashed wide: less is mostly waiting for the last
	for b.Loop() {
		h.Reset()
		for range 8 << 10 {
			h.Write(p)
		}
		sink = h.Sum(nil)
	}
	stop.Store(true)
	wg.Wait()
}
