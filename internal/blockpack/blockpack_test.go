package blockpack_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/blockpack"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// halfOp keeps every other byte of its blocks, laid out by plan.
type halfOp struct{ plan func(*blockpack.Plan) }

func (halfOp) ID() reassemble.OpID                         { return reassemble.OpID{Name: "half", Version: 1} }
func (halfOp) Estimate() reassemble.Speed                  { return reassemble.Speed{Throughput: 1 << 30} }
func (halfOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (o halfOp) Build(ctx context.Context, env reassemble.Env, _ json.RawMessage, in []reassemble.Input, _ int64, w io.Writer) error {
	var p blockpack.Plan
	o.plan(&p)
	return p.Build(ctx, env, in, w, packer)
}
func (o halfOp) BuildRange(ctx context.Context, _ reassemble.Env, _ json.RawMessage, in []reassemble.Input, _, off, n int64, w io.Writer) error {
	var p blockpack.Plan
	o.plan(&p)
	return p.BuildRange(ctx, in, off, n, w, packer)
}

type half struct{}

func packer() (blockpack.Packer, error) { return half{}, nil }
func (half) Close()                     {}
func (half) Pack(_ context.Context, dst, plain []byte, _ int) ([]byte, error) {
	for i := 0; i < len(plain); i += 2 {
		dst = append(dst, plain[i])
	}
	return dst, nil
}

// TestInputsPlaced builds a file of blocks from inputs a, b, c and d, themselves built: each is shown
// at the bytes made of it, or if that is all over, not placed. The file has a chunk of its own: with
// none, the page shows one not placed as if it were the file.
func TestInputsPlaced(t *testing.T) {
	seg := func(in, off, n int64) reassemble.Segment { return reassemble.Segment{Input: in, Off: off, Len: n} }
	sizes := []int64{1000, 2000, 3000, 400}
	for _, tt := range []struct {
		name string
		plan func(*blockpack.Plan)
		want []string
	}{
		{"one after another", func(p *blockpack.Plan) {
			p.Copy(seg(0, 0, 1000))
			p.Block(500, 0, seg(1, 0, 1000))
			p.Block(500, 0, seg(1, 1000, 1000))
			p.Block(1500, 0, seg(2, 0, 3000))
			p.Block(200, 0, seg(3, 0, 400))
		}, []string{"a 0+1000", "b 1000+1000", "c 2000+1500", "d 3500+200"}},
		{"a block of two", func(p *blockpack.Plan) {
			p.Block(1500, 0, seg(0, 0, 1000), seg(1, 0, 2000))
			p.Block(1700, 0, seg(2, 0, 3000), seg(3, 0, 400))
		}, []string{"a 0+500", "b 500+1000", "c 1500+1500", "d 3000+200"}},
		{"one spread among the others", func(p *blockpack.Plan) {
			p.Copy(seg(3, 0, 200))
			p.Block(500, 0, seg(0, 0, 1000))
			p.Block(1000, 0, seg(1, 0, 2000))
			p.Block(1500, 0, seg(2, 0, 3000))
			p.Copy(seg(3, 200, 200))
		}, []string{"a 200+500", "b 700+1000", "c 1700+1500"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reg, st := reassemble.NewRegistry(), memstore.New()
			for _, op := range []reassemble.Op{halfOp{tt.plan}, splice.Op{}} {
				if err := reg.RegisterOp(op); err != nil {
					t.Fatal(err)
				}
			}
			put := func(b []byte, op, params string, in ...reassemble.InputSpec) reassemble.Digests {
				d := st.Identity().Digests(b)
				if _, err := st.PutRecipe(&reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(d), Op: op, Params: json.RawMessage(params), Inputs: in}); err != nil {
					t.Fatal(err)
				}
				return d
			}
			ins, specs, names := [][]byte{}, []reassemble.InputSpec{}, map[int64]string{}
			for i, n := range sizes {
				b := bytes.Repeat([]byte{byte('a' + i)}, int(n))
				l := st.PutBlob(append([]byte("x"), b...))
				d := put(b, "splice@1", fmt.Sprintf(`{"segments":[[0,1,%d]]}`, n), reassemble.RefTo(l.ID, l.Size))
				ins, specs, names[n] = append(ins, b), append(specs, reassemble.RefTo(d.ID, n)), string(rune('a'+i))
			}
			var out bytes.Buffer
			var p blockpack.Plan
			tt.plan(&p)
			made := make([]reassemble.Input, len(ins))
			for i, b := range ins {
				made[i] = plain{bytes.NewReader(b)}
			}
			if err := p.Build(context.Background(), nil, made, &out, packer); err != nil {
				t.Fatal(err)
			}
			whole := put(out.Bytes(), "half@1", "{}", specs...)

			var mu sync.Mutex
			got := map[string]bool{}
			var a *reassemble.Archive
			a = reassemble.New(st, reg, reassemble.WithProgressMin(1), reassemble.WithObserver(func(e reassemble.Event) {
				if _, ok := e.(reassemble.TaskStarted); !ok {
					return
				}
				cs := a.Chunks(nil)
				of := map[uint64]reassemble.TaskChunks{}
				for _, c := range cs {
					of[c.ID] = c
				}
				mu.Lock()
				defer mu.Unlock()
				for _, c := range cs {
					up := of[c.Under]
					if c.Name != "splice@1" || up.Name == "splice@1" {
						continue
					}
					if up.Name == "half@1" && len(up.Ends) == 0 && c.State == reassemble.ChunkActive {
						t.Errorf("the file has no chunk with %d+%d under way", c.At, c.Len)
					}
					if c.Len > 0 {
						got[fmt.Sprintf("%d+%d", c.At, c.Len)] = true
					}
				}
			}))
			defer a.Close()
			if _, err := a.Verify(t.Context(), whole.ID, false); err != nil {
				t.Fatal(err)
			}
			want := []string{}
			for _, w := range tt.want {
				want = append(want, w[2:])
			}
			slices.Sort(want)
			mu.Lock()
			defer mu.Unlock()
			if g := slices.Sorted(maps.Keys(got)); !slices.Equal(g, want) {
				t.Errorf("shown at %q, want %q", g, want)
			}
		})
	}
}

// plain is an input at hand.
type plain struct{ *bytes.Reader }

func (p plain) Stored() bool                   { return true }
func (p plain) ReaderAt() (io.ReaderAt, error) { return p.Reader, nil }
func (p plain) Open() (io.ReadCloser, error)   { return p.OpenRange(0, p.Size()) }
func (p plain) OpenRange(off, n int64) (io.ReadCloser, error) {
	return io.NopCloser(io.NewSectionReader(p.Reader, off, n)), nil
}
