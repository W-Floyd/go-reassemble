//go:build cgo

package builtin

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
	"github.com/W-Floyd/go-reassemble/ops/zipvfs"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestSettingsWhileInUse changes every setting that may be changed while an archive ingests
// and builds, for the race detector, and checks that what is built is still right.
func TestSettingsWhileInUse(t *testing.T) {
	defer reassemble.SetBuildAhead(reassemble.SetBuildAhead(0))
	defer reassemble.SetBuildAheadSmall(reassemble.SetBuildAheadSmall(0))
	defer reassemble.SetSkipGap(reassemble.SetSkipGap(0))
	defer reassemble.SetSkipGapOp(reassemble.SetSkipGapOp(0))
	defer zipvfs.SetMaxHeld(zipvfs.SetMaxHeld(0))
	defer preflate.SetSequentialUpTo(preflate.SetSequentialUpTo(0))
	defer deflate.SetParallelWorkers(deflate.SetParallelWorkers(1))
	defer deflate.SetRankflateFrom(deflate.SetRankflateFrom(0))
	defer deflate.SetZlibUpTo(deflate.SetZlibUpTo(0))
	defer deflate.SetParallelGroup(deflate.SetParallelGroup(1 << 20))
	defer deflate.SetParallelLead(deflate.SetParallelLead(64 << 10))
	a := reassemble.New(memstore.New(), Registry(), reassemble.WithIngestAliases(true))
	defer a.Close()
	quit, gone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(gone)
		for i := int64(0); ; i++ {
			select {
			case <-quit:
				return
			case <-time.After(100 * time.Microsecond):
			}
			on := i % 3 // 0: off
			reassemble.SetBuildAhead(on << 20)
			reassemble.SetBuildAheadSmall(on << 20)
			reassemble.SetSkipGap(on << 10)
			reassemble.SetSkipGapOp(on << 12)
			zipvfs.SetMaxHeld(on << 20)
			preflate.SetSequentialUpTo(on << 10)
			deflate.SetParallelWorkers(int(on))
			deflate.SetRankflateFrom(on << 10)
			deflate.SetZlibUpTo(on << 17)
			deflate.SetParallelGroup((on + 1) << 18)
			deflate.SetParallelLead((on + 1) << 16)
			a.SetDeltaMin(on)
			a.SetDeltaChunks(on << 20)
			a.SetAnchorCut(float64(on) / 8)
			a.SetAnchorMin(int(on))
			a.SetWideHash(on << 10)
			a.SetAliasPin(on << 20)
			a.SetProofHold(on << 20)
			a.SetProgressEvery(time.Duration(on) * time.Second)
			a.SetCopies(on << 20)
			a.SetCopiesMinFree(float64(on) / 8)
			if err := a.SetBuildCache(on << 20); err != nil {
				t.Error(err)
			}
		}
	}()
	for i := range 2 {
		var files []file
		for j := range 4 {
			files = append(files, file{fmt.Sprintf("f%d.gz", j), zlibGzipped(t, text(uint64(10*i+j), 150<<10))})
		}
		b := makeTar(files)
		d, err := a.Ingest(context.Background(), bytes.NewReader(b), reassemble.Hint{Path: "x.tar"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Pack(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Stats(context.Background()); err != nil {
			t.Fatal(err)
		}
		var got bytes.Buffer
		if err := a.Build(context.Background(), d.ID, &got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), b) {
			t.Fatal("built bytes differ")
		}
	}
	close(quit)
	<-gone
}

// TestPackKeepsItsSettings checks that settings changed during a pack, here by its observer to
// ones that refuse the pair, are the next pack's.
func TestPackKeepsItsSettings(t *testing.T) {
	v1 := make([]byte, 4<<20)
	rand.NewChaCha8([32]byte{1}).Read(v1)
	v2 := bytes.Clone(v1)
	for i := 0; i < len(v2); i += 64 << 10 {
		v2[i] ^= 1
	}
	for _, tt := range []struct {
		name   string
		before bool // set before the pack, not during it
		deltas int
	}{{"during", false, 1}, {"before", true, 0}} {
		t.Run(tt.name, func(t *testing.T) {
			var a *reassemble.Archive
			packing, changed := false, false
			set := func() { a.SetDeltaMin(1 << 30); a.SetAnchorCut(2); a.SetAnchorMin(0); changed = true }
			var once sync.Once
			a = reassemble.New(memstore.New(), Registry(), reassemble.WithObserver(func(reassemble.Event) {
				if packing {
					once.Do(set)
				}
			}))
			defer a.Close()
			for _, b := range [][]byte{v1, v2} {
				if _, err := a.Ingest(context.Background(), bytes.NewReader(b), reassemble.Hint{Path: "x"}); err != nil {
					t.Fatal(err)
				}
			}
			if packing = !tt.before; tt.before {
				set()
			}
			rep, err := a.Pack(context.Background())
			if err != nil || rep.Deltas != tt.deltas || !changed {
				t.Errorf("%d deltas (%v), settings changed: %v, want %d", rep.Deltas, err, changed, tt.deltas)
			}
		})
	}
}
