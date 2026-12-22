package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"

	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// TestSharedBuildsRace reads two objects spliced from the same small built inputs, in ranges
// and at random, from many goroutines, while the build cache is cut and raised: every read is
// the object's bytes, whatever the builds shared, kept and discarded meanwhile.
func TestSharedBuildsRace(t *testing.T) {
	st, err := fsstore.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	reg := reassemble.NewRegistry()
	for _, op := range []reassemble.Op{genOp{}, splice.Op{}, flipAtOp{}} {
		if err := reg.RegisterOp(op); err != nil {
			t.Fatal(err)
		}
	}
	const parts = 64
	var inputs []reassemble.InputSpec
	var contents [][]byte
	for k := range parts {
		c := fill(byte(k), 190+k)
		contents = append(contents, c)
		h := putRecipe(t, st, genOp{}.ID(), c, json.RawMessage(fmt.Sprintf(`{"seed":%d}`, k)))
		inputs = append(inputs, reassemble.RefTo(h, int64(len(c))))
	}
	spliced := func(order []int) (reassemble.Hash, []byte) {
		var segs []splice.Segment
		var all []byte
		for _, k := range order {
			segs = append(segs, splice.Segment{int64(k), 0, int64(len(contents[k]))})
			all = append(all, contents[k]...)
		}
		p, _ := json.Marshal(splice.Params{Segments: segs})
		return putRecipe(t, st, splice.ID, all, p, inputs...), all
	}
	fwd, rev := make([]int, parts), make([]int, parts)
	for k := range parts {
		fwd[k], rev[k] = k, parts-1-k
	}
	type object struct {
		h       reassemble.Hash
		content []byte
	}
	var objs []object
	for _, order := range [][]int{fwd, rev} {
		h, c := spliced(order)
		objs = append(objs, object{h, c})
		flipped := make([]byte, len(c))
		for i := range c {
			flipped[i] = ^c[i]
		}
		fh := putRecipe(t, st, flipAtOp{}.ID(), flipped, json.RawMessage("{}"), reassemble.RefTo(h, int64(len(c))))
		objs = append(objs, object{fh, flipped})
	}
	// Each part read at random too, so that the splices' streams of them read their shared
	// builds.
	for k, in := range inputs {
		flipped := make([]byte, len(contents[k]))
		for i := range flipped {
			flipped[i] = ^contents[k][i]
		}
		objs = append(objs, object{putRecipe(t, st, flipAtOp{}.ID(), flipped, json.RawMessage("{}"), in), flipped})
	}
	a := newArchive(t, st, reg, reassemble.WithBuildCache(4<<10))
	ctx := context.Background()
	for _, o := range objs { // range tables
		if _, err := a.Verify(ctx, o.h, false); err != nil {
			t.Fatal(err)
		}
	}
	var g errgroup.Group
	for w := range 32 {
		g.Go(func() error {
			rng := rand.New(rand.NewPCG(uint64(w), 1))
			for range 200 {
				o := objs[rng.IntN(4)]
				if rng.IntN(2) == 0 {
					o = objs[rng.IntN(len(objs))]
				}
				switch rng.IntN(4) {
				case 0:
					if err := a.SetBuildCache(int64(rng.IntN(3)) << 12); err != nil {
						return err
					}
				case 1:
					var b bytes.Buffer
					if err := a.Build(ctx, o.h, &b); err != nil || !bytes.Equal(b.Bytes(), o.content) {
						return fmt.Errorf("build %s: %v", o.h, err)
					}
				default:
					off := rng.Int64N(int64(len(o.content)))
					n := rng.Int64N(int64(len(o.content))-off) + 1
					r, err := a.OpenRange(ctx, o.h, off, n)
					if err != nil {
						return err
					}
					got, err := io.ReadAll(r)
					r.Close()
					if err != nil || !bytes.Equal(got, o.content[off:off+n]) {
						return fmt.Errorf("range [%d, +%d) of %s: %v", off, n, o.h, err)
					}
				}
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}
}

// genOp builds fill(seed, size).
type genOp struct{}

func (genOp) ID() reassemble.OpID                         { return reassemble.OpID{Name: "gen", Version: 1} }
func (genOp) Estimate() reassemble.Speed                  { return reassemble.Speed{Throughput: 1e6} }
func (genOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (genOp) Build(_ context.Context, _ reassemble.Env, params json.RawMessage, _ []reassemble.Input, size int64, w io.Writer) error {
	var p struct{ Seed int }
	if err := json.Unmarshal(params, &p); err != nil {
		return err
	}
	_, err := w.Write(fill(byte(p.Seed), int(size)))
	return err
}
