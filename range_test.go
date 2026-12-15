package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestOpenRange checks OpenRange gives exactly Build's bytes at [off, off+n), for a stored
// blob, an object a recipe builds from blobs, and one a Ranged op builds: at the edges of
// the range, past the end, and at zero and negative bounds.
func TestOpenRange(t *testing.T) {
	st := memstore.New()
	reg := reassemble.NewRegistry()
	for _, op := range []reassemble.Op{catOp{}, patternOp{}} {
		if err := reg.RegisterOp(op); err != nil {
			t.Fatal(err)
		}
	}
	a := reassemble.New(st, reg)

	blob := make([]byte, 1000)
	for i := range blob {
		blob[i] = byte(i*31 + 7)
	}
	bh := st.PutBlob(blob).ID
	checkOpenRange(t, a, bh, blob)

	// cat over two blobs: built, and not Ranged, so OpenRange falls back to building whole.
	part := len(blob) / 2
	left, right := blob[:part], blob[part:]
	lh, rh := st.PutBlob(left).ID, st.PutBlob(right).ID
	ch := putRecipe(t, st, catOp{}.ID(), blob,
		reassemble.RefTo(lh, int64(len(left))), reassemble.RefTo(rh, int64(len(right))))
	checkOpenRange(t, a, ch, blob)

	// pattern: built by a Ranged op, which serves the range itself.
	ph := putRecipe(t, st, patternOp{}.ID(), blob)
	checkOpenRange(t, a, ph, blob)
}

func checkOpenRange(t *testing.T, a *reassemble.Archive, h reassemble.Hash, content []byte) {
	t.Helper()
	size := int64(len(content))
	tests := []struct {
		off, n  int64
		wantErr bool
	}{
		{off: 0, n: 10},
		{off: 1, n: 1},
		{off: size / 2, n: 7},
		{off: size - 1, n: 1},
		{off: size - 1, n: 10},   // clamped to the end
		{off: size - 3, n: size}, // clamped, from near the end
		{off: 0, n: size},
		{off: size, n: 5},       // at the end: empty
		{off: size + 100, n: 5}, // past the end: empty
		{off: size / 2, n: 0},   // empty
		{off: -1, n: 5, wantErr: true},
		{off: 5, n: -1, wantErr: true},
	}
	for _, tt := range tests {
		r, err := a.OpenRange(context.Background(), h, tt.off, tt.n)
		if tt.wantErr {
			if err == nil {
				r.Close()
				t.Errorf("[%d, +%d): no error, want one", tt.off, tt.n)
			}
			continue
		}
		if err != nil {
			t.Fatalf("[%d, +%d): %v", tt.off, tt.n, err)
		}
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("[%d, +%d): reading: %v", tt.off, tt.n, err)
		}
		r.Close()
		hi := min(tt.off+tt.n, size)
		want := []byte{}
		if tt.off < hi {
			want = content[tt.off:hi]
		}
		if !bytes.Equal(got, want) {
			t.Errorf("[%d, +%d): got %d bytes %q, want %q", tt.off, tt.n, len(got), got[:min(len(got), 16)], want[:min(len(want), 16)])
		}
	}
}

func putRecipe(t *testing.T, st *memstore.Store, op reassemble.OpID, content []byte, inputs ...reassemble.InputSpec) reassemble.Hash {
	t.Helper()
	dg := reassemble.NewDigester(reassemble.DefaultHash)
	dg.Write(content)
	if inputs == nil {
		inputs = []reassemble.InputSpec{}
	}
	r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(dg.Sum()),
		Op: op.String(), Params: json.RawMessage("{}"), Inputs: inputs}
	if _, err := st.PutRecipe(r); err != nil {
		t.Fatal(err)
	}
	return r.Target.ID
}

// patternOp fills its output with a function of each byte's absolute offset, so any range
// of it is built without building what comes before: a Ranged op with no inputs.
type patternOp struct{}

func (patternOp) ID() reassemble.OpID        { return reassemble.OpID{Name: "pattern", Version: 1} }
func (patternOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1 << 30} }
func (patternOp) Check(_ json.RawMessage, inputs []int64, _ int64) error {
	if len(inputs) != 0 {
		return fmt.Errorf("pattern: %d inputs, want 0", len(inputs))
	}
	return nil
}

func patternByte(i int64) byte { return byte(i*31 + 7) }

func writePattern(w io.Writer, off, n int64) error {
	buf := make([]byte, 64<<10)
	for n > 0 {
		k := min(n, int64(len(buf)))
		for i := range k {
			buf[i] = patternByte(off + int64(i))
		}
		if _, err := w.Write(buf[:k]); err != nil {
			return err
		}
		off, n = off+k, n-k
	}
	return nil
}

func (patternOp) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, size int64, w io.Writer) error {
	return writePattern(w, 0, size)
}

func (patternOp) BuildRange(_ context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, _, off, n int64, w io.Writer) error {
	return writePattern(w, off, n)
}

// TestOpenRangeStopsTheBuild checks the fallback for an op that is not Ranged stops the
// build once the range has been written, instead of building to the object's end.
func TestOpenRangeStopsTheBuild(t *testing.T) {
	st := memstore.New()
	reg := reassemble.NewRegistry()
	var written int64
	if err := reg.RegisterOp(slowOp{&written}); err != nil {
		t.Fatal(err)
	}
	const size = 16 << 20
	content := make([]byte, size)
	for i := range content {
		content[i] = byte(i)
	}
	h := putRecipe(t, st, slowOp{}.ID(), content)
	a := reassemble.New(st, reg)

	written = 0
	r, err := a.OpenRange(context.Background(), h, 1<<20, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	if !bytes.Equal(got, content[1<<20:2<<20]) {
		t.Error("the range's bytes are not the object's")
	}
	if written > 3<<20 {
		t.Errorf("the build wrote %d bytes of a %d MiB object for its [1, +1) MiB range", written>>20, size>>20)
	}
}

// slowOp writes its output in 1 MiB chunks, recording how much, and stops when ctx is
// canceled: what a build the range is done with is stopped by.
type slowOp struct{ written *int64 }

func (slowOp) ID() reassemble.OpID                               { return reassemble.OpID{Name: "slow", Version: 1} }
func (slowOp) Estimate() reassemble.Speed                        { return reassemble.Speed{Throughput: 1 << 30} }
func (slowOp) Check(_ json.RawMessage, _ []int64, _ int64) error { return nil }

func (o slowOp) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, size int64, w io.Writer) error {
	buf := make([]byte, 1<<20)
	for i := range buf {
		buf[i] = byte(i)
	}
	var done int64
	for done < size {
		if err := ctx.Err(); err != nil {
			return err
		}
		k := min(size-done, int64(len(buf)))
		if _, err := w.Write(buf[:k]); err != nil {
			return err
		}
		done += k
		*o.written += k
	}
	return nil
}

// TestOpenBigBlob checks Open reads a stored blob of WithProgressMin's size and more: it
// pipes the blob through runInner, which made a build task named after the object's op —
// nil for a blob, which has none.
func TestOpenBigBlob(t *testing.T) {
	st := memstore.New()
	big := make([]byte, 70<<20)
	for i := range big {
		big[i] = byte(i * 7)
	}
	h := st.PutBlob(big).ID
	a := reassemble.New(st, reassemble.NewRegistry())
	r, size, err := a.Open(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	if size != int64(len(big)) || !bytes.Equal(got, big) {
		t.Errorf("read %d bytes of %d", len(got), size)
	}
}
