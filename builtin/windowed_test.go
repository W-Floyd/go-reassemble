package builtin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// flipOp is its input, each byte inverted, and only builds whole; flipRangedOp builds ranges.
type flipOp struct{}

func (flipOp) ID() reassemble.OpID        { return reassemble.OpID{Name: "flip", Version: 1} }
func (flipOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1e6} }
func (flipOp) Check(_ json.RawMessage, in []int64, size int64) error {
	if len(in) != 1 || in[0] != size {
		return errors.New("want one input of its size")
	}
	return nil
}
func (flipOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, in []reassemble.Input, _ int64, w io.Writer) error {
	r, err := in[0].Open()
	if err != nil {
		return err
	}
	defer r.Close()
	return flip(w, r)
}

type flipRangedOp struct{ flipOp }

func (flipRangedOp) ID() reassemble.OpID { return reassemble.OpID{Name: "flipranged", Version: 1} }
func (flipRangedOp) BuildRange(_ context.Context, _ reassemble.Env, _ json.RawMessage, in []reassemble.Input, _, off, n int64, w io.Writer) error {
	r, err := in[0].OpenRange(off, n)
	if err != nil {
		return err
	}
	defer r.Close()
	return flip(w, r)
}

func flip(w io.Writer, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	for i := range b {
		b[i] ^= 0xff
	}
	_, err = w.Write(b)
	return err
}

// flipAna decomposes what begins "FLIP" and its name.
type flipAna struct {
	name string
	op   reassemble.OpID
}

func (f flipAna) ID() reassemble.OpID { return reassemble.OpID{Name: "flip" + f.name, Version: 1} }
func (f flipAna) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("FLIP"+f.name))
}
func (f flipAna) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	var b bytes.Buffer
	if err := flip(&b, io.NewSectionReader(obj, 0, obj.Size())); err != nil {
		return nil, err
	}
	in, err := emit.Child(&b, reassemble.Hint{Path: "content"})
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{Op: f.op, Params: struct{}{}, Inputs: []reassemble.InputSpec{in}}, nil
}

// TestRescanWindowBase: a rescan that decomposes the base of chunked deltas keeps its blob while
// they would otherwise build it whole for each window, through any number of them, and a later
// one frees it.
func TestRescanWindowBase(t *testing.T) {
	ctx := context.Background()
	r := rand.New(rand.NewPCG(3, 4))
	noise := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	// b is a delta of a, and c of b: it has nothing in common with a.
	body, more := noise(9<<20), noise(9<<20)
	objs := [][]byte{
		slices.Concat([]byte("FLIPa"), body, noise(9<<20)),
		slices.Concat([]byte("FLIPb"), body, more),
		slices.Concat([]byte("FLIPc"), noise(9<<20), more),
	}
	type step struct {
		opens string // the objects there are analyzers for
		kept  bool   // whether a's blob is
	}
	for _, tt := range []struct {
		name  string
		op    reassemble.Op
		keep  bool
		steps []step
	}{
		{"one by one", flipOp{}, false, []step{{"a", true}, {"a", true}, {"ab", true}, {"abc", false}}},
		{"the last delta first", flipOp{}, false, []step{{"c", true}, {"ac", true}, {"abc", false}}},
		{"all at once", flipOp{}, false, []step{{"abc", false}}},
		{"ranged", flipRangedOp{}, false, []step{{"a", false}}},
		{"blobs kept", flipOp{}, true, []step{{"a", true}, {"abc", true}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			st, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			ids := make([]reassemble.Hash, len(objs))
			reg := Registry()
			reg.RegisterOp(tt.op) // for newArchive's check at the end
			a := newArchive(t, st, reg)
			for i, b := range slices.Backward(objs) { // pack keeps the last whole
				d, err := a.Ingest(ctx, bytes.NewReader(b), reassemble.Hint{Path: string(rune('a' + i))})
				if err != nil {
					t.Fatal(err)
				}
				ids[i] = d.ID
				if _, err := a.Pack(ctx); err != nil {
					t.Fatal(err)
				}
			}
			stored := func(h reassemble.Hash) bool {
				_, err := st.BlobSize(h)
				if err != nil && !errors.Is(err, reassemble.ErrNotFound) {
					t.Fatal(err)
				}
				return err == nil
			}
			if !stored(ids[0]) || stored(ids[1]) || stored(ids[2]) {
				t.Fatalf("blobs %v %v %v; want only a's", stored(ids[0]), stored(ids[1]), stored(ids[2]))
			}
			for _, s := range tt.steps {
				reg := Registry()
				reg.RegisterOp(tt.op)
				for _, n := range strings.Split(s.opens, "") {
					reg.RegisterAnalyzer(flipAna{n, tt.op.ID()}, 100)
				}
				a := newArchive(t, st, reg, reassemble.WithKeepBlobs(tt.keep))
				if _, err := a.Rescan(ctx); err != nil {
					t.Fatal(err)
				}
				if got := stored(ids[0]); got != s.kept {
					t.Fatalf("analyzers for %s: a's blob stored %v, want %v", s.opens, got, s.kept)
				}
				if more, err := a.Untried(); err != nil || more {
					t.Errorf("analyzers for %s: untried %v, %v, after a rescan", s.opens, more, err)
				}
				for i, h := range ids {
					var got bytes.Buffer
					if err := a.Build(ctx, h, &got); err != nil || !bytes.Equal(got.Bytes(), objs[i]) {
						t.Errorf("analyzers for %s: object %d: %d bytes, %v", s.opens, i, got.Len(), err)
					}
				}
			}
		})
	}
}

// flipOp2 is flipOp's next version, which builds ranges, and is no faster.
type flipOp2 struct{ flipRangedOp }

func (flipOp2) ID() reassemble.OpID        { return reassemble.OpID{Name: "flip", Version: 2} }
func (flipOp2) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1e5} }

// TestPlanRanged: of an op's versions, one that builds ranges is planned though an older that
// does not is faster, whichever recipe is stored first.
func TestPlanRanged(t *testing.T) {
	ctx := context.Background()
	for _, ops := range [][]reassemble.Op{{flipOp{}, flipOp2{}}, {flipOp2{}, flipOp{}}} {
		st := memstore.New()
		reg := Registry()
		reg.RegisterOp(flipOp{})
		reg.RegisterOp(flipOp2{})
		a := newArchive(t, st, reg)
		in, err := a.Ingest(ctx, strings.NewReader("abc"), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		out, err := a.Ingest(ctx, strings.NewReader("\x9e\x9d\x9c"), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range ops {
			if _, err := st.PutRecipe(&reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(out), Op: op.ID().String(),
				Params: json.RawMessage("{}"), Inputs: []reassemble.InputSpec{reassemble.RefTo(in.ID, in.Size)}}); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.TrashBlob(out.ID, reassemble.ReasonDecomposed); err != nil {
			t.Fatal(err)
		}
		if p, err := a.Plan(out.ID); err != nil || p.Recipe.Op != "flip@2" {
			t.Errorf("%s stored first: planned %+v, %v; want flip@2", ops[0].ID(), p, err)
		}
	}
}
