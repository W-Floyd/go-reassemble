//go:build cgo

package builtin

import (
	"bytes"
	"context"
	"fmt"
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
	defer zipvfs.SetMaxHeld(zipvfs.SetMaxHeld(0))
	defer preflate.SetSequentialUpTo(preflate.SetSequentialUpTo(0))
	defer deflate.SetParallelWorkers(deflate.SetParallelWorkers(1))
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
			zipvfs.SetMaxHeld(on << 20)
			preflate.SetSequentialUpTo(on << 10)
			deflate.SetParallelWorkers(int(on))
			a.SetWideHash(on << 10)
			a.SetAliasPin(on << 20)
			a.SetProofHold(on << 20)
			a.SetProgressEvery(time.Duration(on) * time.Second)
			if err := a.SetBuildCache(on << 20); err != nil {
				t.Error(err)
			}
		}
	}()
	for i := range 4 {
		var files []file
		for j := range 6 {
			files = append(files, file{fmt.Sprintf("f%d.gz", j), zlibGzipped(t, text(uint64(10*i+j), 300<<10))})
		}
		b := zlibGzipped(t, makeTar(files))
		d, err := a.Ingest(context.Background(), bytes.NewReader(b), reassemble.Hint{Path: "x.tar.gz"})
		if err != nil {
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
