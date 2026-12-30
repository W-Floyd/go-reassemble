package builtin

import (
	"bytes"
	"context"
	"slices"
	"sync/atomic"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// trashCounter counts the reads of trash, and has none if empty.
type trashCounter struct {
	*memstore.Store
	empty bool
	reads atomic.Int32
}

func (s *trashCounter) InTrash(h reassemble.Hash, size int64) (bool, error) {
	if s.empty {
		return false, nil
	}
	return s.Store.InTrash(h, size)
}

func (s *trashCounter) OpenTrashed(h reassemble.Hash) (reassemble.Blob, error) {
	s.reads.Add(1)
	return s.Store.OpenTrashed(h)
}

// TestPackBaseInTrash packs an object against a base that is a whole delta, its own bytes in trash:
// they are read there, and the object is stored as if they were not. A base read at random makes a
// chunked delta, and this one is only so until it is purged.
func TestPackBaseInTrash(t *testing.T) {
	const m = 1 << 20
	x, y := rnd(1, 8*m), rnd(2, 8*m) // y, from the 8 MiB chunks take
	last := slices.Concat(x, rnd(3, 8*m))
	base := slices.Concat(x, y)
	target := slices.Concat(y[:m], rnd(4, 4096), y[m:]) // nothing of last, which would else be made a delta of it
	var recipes []reassemble.Hash
	for _, tt := range []struct {
		name  string
		empty bool
	}{{"in trash", false}, {"purged", true}} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := &trashCounter{Store: memstore.New(), empty: tt.empty}
			pack := func(want int, chunkMin int64, objs ...[]byte) *reassemble.Archive {
				t.Helper()
				a := newArchive(t, st, Registry(), reassemble.WithLog(t.Logf), reassemble.WithDeltaChunks(chunkMin), reassemble.WithBuildCache(0))
				for _, b := range objs {
					if _, err := a.Ingest(ctx, bytes.NewReader(b), reassemble.Hint{Path: "tool"}); err != nil {
						t.Fatal(err)
					}
				}
				if rep, err := a.Pack(ctx); err != nil || rep.Deltas != want {
					t.Fatalf("%d deltas, %v; want %d", rep.Deltas, err, want)
				}
				return a
			}
			pack(1, 0, base, last)
			if n := st.reads.Load(); n != 0 {
				t.Errorf("trash read %d times before anything was in it", n)
			}
			a := pack(1, m, target)
			if n := st.reads.Load(); (n > 0) == tt.empty {
				t.Errorf("trash read %d times", n)
			}
			id := reassemble.DefaultHash.Sum(target)
			rs, err := st.Recipes(id)
			if err != nil || len(rs) != 1 || rs[0].Op != "hdiffpatch@1" || rs[0].Inputs[0].Ref.ID != reassemble.DefaultHash.Sum(base) {
				t.Fatalf("recipes %+v, %v; want a whole delta of the base", rs, err)
			}
			rid, err := rs[0].ID()
			if err != nil {
				t.Fatal(err)
			}
			recipes = append(recipes, rid)
			st.empty = true
			var got bytes.Buffer
			if err := a.Build(ctx, id, &got); err != nil || !bytes.Equal(got.Bytes(), target) {
				t.Errorf("built %d bytes, %v", got.Len(), err)
			}
		})
	}
	if len(recipes) == 2 && recipes[0] != recipes[1] {
		t.Error("stored otherwise than with nothing in trash")
	}
}
