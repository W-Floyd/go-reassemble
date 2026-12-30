package reassemble_test

import (
	"context"
	"io"
	"path/filepath"
	"sync"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// orderedAt is size made-up bytes. It counts the passes over them, and the reads that neither go on
// where the last ended nor start another pass once one has.
type orderedAt struct {
	size          int64
	mu            sync.Mutex
	at            int64
	passes, stray int
}

func (o *orderedAt) ReadAt(p []byte, off int64) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	switch {
	case off == 0 && (o.passes == 0 || o.at == o.size):
		o.passes++
	case off != o.at:
		o.stray++
	}
	o.at = off + int64(len(p))
	for i := range p {
		p[i] = byte((uint64(off) + uint64(i)) * 0x9e3779b97f4a7c15 >> 56)
	}
	return len(p), nil
}

// TestStoreEffortReadsInOrder: at EffortStore nothing is read ahead of a pass from start to end, which
// a caller's reader may rely on; only a file not held is read again, to be stored.
func TestStoreEffortReadsInOrder(t *testing.T) {
	fs, err := fsstore.Init(filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	for _, st := range []reassemble.Store{memstore.New(), fs} {
		a := reassemble.New(st, reassemble.NewRegistry(), reassemble.WithEffort(reassemble.EffortStore))
		for _, size := range []int64{1, 100, 1 << 20, 40<<20 + 1} {
			for _, name := range []string{"x.bin", "x.zip", "x.zip.001"} {
				r := &orderedAt{size: size}
				want := 1
				if name == "x.bin" { // the others are its bytes
					want = 2
				}
				d, err := a.Ingest(context.Background(), io.NewSectionReader(r, 0, size), reassemble.Hint{Path: name})
				if err != nil || d.Size != size {
					t.Fatalf("%s of %d: %+v, %v", name, size, d, err)
				}
				if r.stray != 0 || r.passes != want || r.at != size {
					t.Errorf("%T, %s of %d: %d reads out of order, %d passes, ended at %d; want %d passes", st, name, size, r.stray, r.passes, r.at, want)
				}
			}
		}
	}
}
