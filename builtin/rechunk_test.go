package builtin

import (
	"bytes"
	"context"
	"math/rand/v2"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// TestRechunkWindowBase: a whole delta smaller than the chunk size is rechunked if a
// chunked delta's windows are of it, and otherwise not.
func TestRechunkWindowBase(t *testing.T) {
	ctx := context.Background()
	st, err := fsstore.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	reg := Registry()
	r := rand.New(rand.NewPCG(1, 2))
	noise := func(n int) []byte {
		b := make([]byte, n<<20)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	x, y, z := noise(8), noise(4), noise(8)
	objs := [][]byte{
		slices.Concat(x, y, noise(5)), slices.Concat(x, y), // 17 MiB, in chunks of 12
		slices.Concat(z, noise(4)), slices.Concat(z, noise(4)), // a pair too small for chunks
		slices.Concat(x, noise(4)), // the 12's base, once here
	}
	var ids []reassemble.Hash
	ops := func() (out []string) {
		for _, h := range ids {
			rs, err := st.Recipes(h)
			if err != nil {
				t.Fatal(err)
			}
			op := ""
			for _, r := range rs {
				op += r.Op
			}
			out = append(out, op)
		}
		return out
	}
	const whole, chunks = "hdiffpatch@1", "splice@1"
	for i, tt := range []struct {
		objs      int // in the store
		chunkMin  int64
		rechunked int
		want      []string
	}{
		{4, 16 << 20, 0, []string{chunks, "", whole, ""}},
		{5, 0, 0, []string{chunks, whole, whole, "", ""}},
		{5, 16 << 20, 1, []string{chunks, chunks, whole, "", ""}},
		{5, 16 << 20, 0, []string{chunks, chunks, whole, "", ""}},
	} {
		a := newArchive(t, st, reg, reassemble.WithDeltaChunks(tt.chunkMin))
		for _, b := range objs[len(ids):tt.objs] {
			d, err := a.Ingest(ctx, bytes.NewReader(b), reassemble.Hint{Path: string(rune('a' + len(ids)))})
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, d.ID)
		}
		rep, err := a.Pack(ctx)
		if got := ops(); err != nil || rep.Rechunked != tt.rechunked || !slices.Equal(got, tt.want) {
			t.Fatalf("pack %d: %d rechunked, %q, %v; want %d, %q", i, rep.Rechunked, got, err, tt.rechunked, tt.want)
		}
	}
	a := newArchive(t, st, reg)
	for i, h := range ids {
		var got bytes.Buffer
		if err := a.Build(ctx, h, &got); err != nil || !bytes.Equal(got.Bytes(), objs[i]) {
			t.Errorf("object %d: %d bytes, %v", i, got.Len(), err)
		}
	}
}
