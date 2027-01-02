package lz4

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"

	golz4 "github.com/W-Floyd/go-lz4/lz4"
	"github.com/W-Floyd/go-lz4/lz4frame"

	reassemble "github.com/W-Floyd/go-reassemble"
	op "github.com/W-Floyd/go-reassemble/ops/lz4"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// text is n bytes that every level compresses otherwise.
func text(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 1))
	var b bytes.Buffer
	for b.Len() < n {
		fmt.Fprintf(&b, "%x of some text, %d again and %x\n", r.Uint64()>>r.IntN(60), r.IntN(500), r.IntN(1<<16))
	}
	return b.Bytes()[:n]
}

// TestKnownLibraries: a frame is searched for only if no library known fits it, and is decomposed
// only by one that gives all its bytes, however far in the last known goes wrong.
func TestKnownLibraries(t *testing.T) {
	frame := func(seed uint64, level int, f lz4frame.Program) []byte {
		f.Version.Release, f.Level = golz4.V1_9_4, level
		b, _ := f.Compress(t.Context(), nil, text(seed, 150_000))
		return b
	}
	legacy := lz4frame.Program{Legacy: true}
	small := lz4frame.Program{BlockSize: lz4frame.Block64K}
	// Its first block is level 12's, the rest level 9's.
	mixed := func() []byte {
		plain := text(7, 150_000)
		var b []byte
		for i, level := range []int{12, 9} {
			f := small
			f.Version.Release, f.Level, f.NoContentChecksum = golz4.V1_9_4, level, true
			c, _ := f.Compress(t.Context(), nil, plain)
			at := []int{7}
			for at[len(at)-1] < len(c)-4 {
				p := at[len(at)-1]
				at = append(at, p+4+int(uint32(c[p])|uint32(c[p+1])<<8|uint32(c[p+2])<<16))
			}
			if i == 0 {
				b = append(b, c[:at[1]]...)
			} else {
				b = append(b, c[at[1]:]...)
			}
		}
		return b
	}()
	damaged := frame(8, 12, small)
	damaged[len(damaged)-1] ^= 1
	type round struct {
		frames   [][]byte // at once
		restart  bool     // before it: only the store is left
		searches int64
		opaque   int // of them
	}
	for _, tt := range []struct {
		name   string
		rounds []round
	}{
		{"one library", []round{{frames: [][]byte{frame(1, 12, legacy)}, searches: 1}, {frames: [][]byte{frame(2, 12, legacy), frame(3, 12, small)}}}},
		{"several at once", []round{{frames: [][]byte{frame(1, 12, legacy), frame(2, 12, legacy), frame(3, 12, legacy), frame(4, 12, legacy)}, searches: 1}}},
		{"after a restart", []round{{frames: [][]byte{frame(1, 12, legacy)}, searches: 1}, {restart: true, frames: [][]byte{frame(2, 12, legacy)}}}},
		{"another level", []round{{frames: [][]byte{frame(1, 12, small)}, searches: 1}, {frames: [][]byte{frame(2, 9, small)}, searches: 1},
			{frames: [][]byte{frame(3, 9, small)}}, {frames: [][]byte{frame(4, 9, small), frame(5, 12, small)}}}},
		{"the first block alone fits", []round{{frames: [][]byte{frame(1, 12, small)}, searches: 1}, {frames: [][]byte{mixed}, searches: 1, opaque: 1}}},
		{"a checksum wrong", []round{{frames: [][]byte{frame(1, 12, small)}, searches: 1}, {frames: [][]byte{damaged}, opaque: 1}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := memstore.New()
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(op.Op{}); err != nil {
				t.Fatal(err)
			}
			if err := reg.RegisterAnalyzer(Analyzer{}, 0); err != nil {
				t.Fatal(err)
			}
			known.list = nil
			for i, r := range tt.rounds {
				if r.restart {
					known.list = nil
				}
				a := reassemble.New(st, reg)
				before := searches.Load()
				var wg sync.WaitGroup
				opaque := make([]int, len(r.frames))
				for n, f := range r.frames {
					wg.Go(func() {
						d, err := a.Ingest(ctx, bytes.NewReader(f), reassemble.Hint{Path: "x.lz4"})
						if err != nil {
							t.Error(err)
							return
						}
						if rs, err := st.Recipes(d.ID); err != nil {
							t.Error(err)
						} else if len(rs) == 0 {
							opaque[n] = 1
						}
						var got bytes.Buffer
						if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), f) {
							t.Errorf("round %d: frame %d does not build: %v", i, n, err)
						}
					})
				}
				wg.Wait()
				sum := 0
				for _, o := range opaque {
					sum += o
				}
				if n := searches.Load() - before; n != r.searches || sum != r.opaque {
					t.Errorf("round %d: %d searches, %d opaque, want %d, %d", i, n, sum, r.searches, r.opaque)
				}
				a.Close()
			}
		})
	}
}
