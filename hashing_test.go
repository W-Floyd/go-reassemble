package reassemble_test

import (
	"bytes"
	"context"
	"sync"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestHashingProgress: what of a new file its decomposition did not read is hashed after it,
// as a phase of its own, under the ingest.
func TestHashingProgress(t *testing.T) {
	const size, readFirst = 16 << 20, 1 << 20 // the ingest's first read, to sniff
	var mu sync.Mutex
	var phases []reassemble.Phase
	var last reassemble.Progress
	ingest, parent := uint64(0), uint64(0)
	a := newArchive(t, memstore.New(), reassemble.NewRegistry(), reassemble.WithProgressMin(readFirst), reassemble.WithObserver(func(e reassemble.Event) {
		mu.Lock()
		defer mu.Unlock()
		switch e := e.(type) {
		case reassemble.Phase:
			phases = append(phases, e)
		case reassemble.Progress:
			if e.Op == "hashing" {
				last = e
			}
		case reassemble.TaskStarted:
			switch e.Status.Kind {
			case "ingest":
				ingest = e.Status.ID
			case "hashing":
				parent = e.Status.Parent
			}
		}
	}))
	if _, err := a.Ingest(context.Background(), bytes.NewReader(planNoise(1, size)), reassemble.Hint{Path: "f"}); err != nil {
		t.Fatal(err)
	}
	if len(phases) != 2 || phases[1].Op != "hashing" || phases[1].Object != "f" || phases[1].Total < size-readFirst || phases[1].Total > size {
		t.Fatalf("phases %+v", phases)
	}
	if last.Total != phases[1].Total || last.Done != last.Total {
		t.Errorf("hashing ended at %d of %d", last.Done, last.Total)
	}
	if ingest == 0 || parent != ingest {
		t.Errorf("hashing is under task %d, not the ingest's %d", parent, ingest)
	}
}
