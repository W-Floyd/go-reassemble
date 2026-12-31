package reassemble_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// planStore passes on a store's planning methods, counting the objects looked up; before, if
// set, is called as each lookup begins.
type planStore struct {
	reassemble.Store
	reassemble.PlanChanger
	looked int
	before func()
}

func newPlanStore(st reassemble.Store) *planStore {
	return &planStore{Store: st, PlanChanger: st.(reassemble.PlanChanger)}
}

func (p *planStore) LookupForPlan(hs []reassemble.Hash) (map[reassemble.Hash]int64, map[reassemble.Hash][]*reassemble.Recipe, error) {
	p.looked += len(hs)
	if p.before != nil {
		p.before()
	}
	return p.Store.(reassemble.PlanLookup).LookupForPlan(hs)
}

func planNoise(seed uint64, n int) []byte {
	r, b := rand.New(rand.NewPCG(seed, 1)), make([]byte, 0, n+8)
	for len(b) < n {
		b = binary.LittleEndian.AppendUint64(b, r.Uint64())
	}
	return b[:n]
}

// spliced is the recipe of body from the parts it is made of, in order.
func spliced(t *testing.T, st reassemble.Store, op reassemble.OpID, body []byte, parts ...reassemble.InputSpec) *reassemble.Recipe {
	t.Helper()
	params := json.RawMessage("{}")
	if op == splice.ID {
		var p splice.Params
		for i, in := range parts {
			p.Segments = append(p.Segments, splice.Segment{int64(i), 0, in.Size()})
		}
		var err error
		if params, err = json.Marshal(p); err != nil {
			t.Fatal(err)
		}
	}
	return &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(st.Identity().Digests(body)), Op: op.String(), Params: params, Inputs: parts}
}

func planRegistry(t *testing.T) *reassemble.Registry {
	reg := reassemble.NewRegistry()
	for _, op := range []reassemble.Op{catOp{}, splice.Op{}} {
		if err := reg.RegisterOp(op); err != nil {
			t.Fatal(err)
		}
	}
	return reg
}

func readAt(a *reassemble.Archive, h reassemble.Hash, off, n int64) ([]byte, error) {
	r, err := a.OpenRange(context.Background(), h, off, n)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// partReads read the n bytes of h from off, or part, an object that is those cut from h.
var partReads = []struct {
	name string
	read func(a *reassemble.Archive, h reassemble.Hash, size int64, part reassemble.Hash, off, n int64) ([]byte, error)
}{
	{"range", func(a *reassemble.Archive, h reassemble.Hash, _ int64, _ reassemble.Hash, off, n int64) ([]byte, error) {
		return readAt(a, h, off, n)
	}},
	{"analyzer", func(a *reassemble.Archive, h reassemble.Hash, size int64, _ reassemble.Hash, off, n int64) ([]byte, error) {
		b := make([]byte, n)
		return b, reassemble.ReadBuilt(context.Background(), a, h, size, b, off)
	}},
	{"analyzer of a part", func(a *reassemble.Archive, _ reassemble.Hash, _ int64, part reassemble.Hash, _, n int64) ([]byte, error) {
		b := make([]byte, n)
		return b, reassemble.ReadBuilt(context.Background(), a, part, n, b, 0)
	}},
	{"build of a part", func(a *reassemble.Archive, _ reassemble.Hash, _ int64, part reassemble.Hash, _, _ int64) ([]byte, error) {
		var b bytes.Buffer
		err := a.Build(context.Background(), part, &b)
		return b.Bytes(), err
	}},
	{"open of a part", func(a *reassemble.Archive, _ reassemble.Hash, _ int64, part reassemble.Hash, _, _ int64) ([]byte, error) {
		r, _, err := a.Open(context.Background(), part)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return io.ReadAll(r)
	}},
}

// cutFrom stores the recipe of the n bytes of whole from off, cut from it.
func cutFrom(t *testing.T, st reassemble.Store, whole []byte, off, n int64) reassemble.Hash {
	t.Helper()
	r := spliced(t, st, splice.ID, whole[off:off+n], reassemble.RefTo(st.Identity().Digests(whole).ID, int64(len(whole))))
	r.Params, _ = json.Marshal(splice.Params{Segments: []splice.Segment{{0, off, n}}})
	if _, err := st.PutRecipe(r); err != nil {
		t.Fatal(err)
	}
	return r.Target.ID
}

// A small range of an object of many inputs, or an object cut from it, looks up the few it touches, the first time and,
// but for what has changed, never again: others' commits do not empty the cache.
func TestRangeLooksUpItsInputs(t *testing.T) {
	for _, s := range []struct {
		name string
		open func(t *testing.T) reassemble.Store
	}{
		{"memstore", func(*testing.T) reassemble.Store { return memstore.New() }},
		{"fsstore", func(t *testing.T) reassemble.Store {
			st, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			return st
		}},
	} {
		t.Run(s.name, func(t *testing.T) {
			st := s.open(t)
			const small, inputs = 32, 50_000
			body := planNoise(1, 8<<16+inputs*small)
			var parts []reassemble.InputSpec
			batch := func(fn func(st reassemble.Store) error) error { return fn(st) }
			if b, ok := st.(reassemble.ScopedBatcher); ok {
				batch = b.BatchScope
			}
			var whole *reassemble.Recipe
			if err := batch(func(st reassemble.Store) error {
				for off := 0; off < len(body); {
					n := 64 << 10
					if off >= 8<<16 {
						n = small
					}
					d := putBlob(t, st, body[off:off+n])
					parts = append(parts, reassemble.RefTo(d.ID, d.Size))
					off += n
				}
				whole = spliced(t, st, splice.ID, body, parts...)
				_, err := st.PutRecipe(whole)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			h := whole.Target.ID
			reg := planRegistry(t)
			// Built whole once, which records its range table.
			if err := newArchive(t, st, reg).Build(context.Background(), h, io.Discard); err != nil {
				t.Fatal(err)
			}
			const at, cut = 65 << 10, 100 << 10 // more than is read to sniff it
			part := cutFrom(t, st, body, at, cut)
			ps := newPlanStore(st)
			for _, m := range partReads {
				if m.name == "analyzer" { // splice has no Random: it is built from its start
					continue
				}
				ps.looked = 0
				got, err := m.read(newArchive(t, ps, reg), h, int64(len(body)), part, at, cut)
				if err != nil || !bytes.Equal(got, body[at:at+cut]) {
					t.Fatalf("%s: %d bytes, %v", m.name, len(got), err)
				}
				if ps.looked > 16 {
					t.Errorf("%s: %d objects looked up, want at most 16", m.name, ps.looked)
				}
			}
			a := newArchive(t, ps, reg)
			check := func(when string, most int) {
				t.Helper()
				ps.looked = 0
				got, err := readAt(a, h, 0, 8<<10)
				if err != nil || !bytes.Equal(got, body[:8<<10]) {
					t.Fatalf("%s: %d bytes, %v", when, len(got), err)
				}
				if ps.looked > most {
					t.Errorf("%s: %d objects looked up, want at most %d", when, ps.looked, most)
				}
			}
			check("first", 16)
			check("again", 0)
			for i := range 20 { // as a pack stores a delta and drops the blob
				d := putBlob(t, st, planNoise(uint64(100+i), 100))
				base := putBlob(t, st, planNoise(uint64(200+i), 100))
				if err := batch(func(st reassemble.Store) error {
					if _, err := st.PutRecipe(spliced(t, st, splice.ID, planNoise(uint64(100+i), 100), reassemble.RefTo(base.ID, 100))); err != nil {
						return err
					}
					return st.TrashBlob(d.ID, "test")
				}); err != nil {
					t.Fatal(err)
				}
				check("after another object's commit", 0)
			}
			if err := batch(func(st reassemble.Store) error { // the first input, now by a recipe
				d := putBlob(t, st, body[:100])
				e := putBlob(t, st, body[100:64<<10])
				if _, err := st.PutRecipe(spliced(t, st, splice.ID, body[:64<<10], reassemble.RefTo(d.ID, d.Size), reassemble.RefTo(e.ID, e.Size))); err != nil {
					return err
				}
				return st.TrashBlob(parts[0].Ref.ID, "test")
			}); err != nil {
				t.Fatal(err)
			}
			check("an input changed", 8)
			check("and again", 0)
		})
	}
}

// A range read of an object, one of whose options cannot be built, is served by another,
// whichever way it fails, however deep, and however much was read before it did.
func TestRangeFallsBack(t *testing.T) {
	x := planNoise(1, 700<<10) // three groups
	const cut = 400 << 10
	n := int64(len(x))
	put := func(t *testing.T, st reassemble.Store, r *reassemble.Recipe) reassemble.InputSpec {
		t.Helper()
		if _, err := st.PutRecipe(r); err != nil {
			t.Fatal(err)
		}
		return reassemble.RefTo(r.Target.ID, r.Target.Size)
	}
	blob := func(t *testing.T, st reassemble.Store, b []byte) reassemble.InputSpec {
		d := putBlob(t, st, b)
		return reassemble.RefTo(d.ID, d.Size)
	}
	missing := func(st reassemble.Store, b []byte) reassemble.InputSpec {
		return reassemble.RefTo(st.Identity().Digests(b).ID, int64(len(b)))
	}
	cat := catOp{}.ID()
	// other gives x another option, tried after a splice: its op builds no ranges.
	other := func(t *testing.T, st reassemble.Store) {
		put(t, st, spliced(t, st, cat, x, blob(t, st, x[:100]), blob(t, st, x[100:])))
	}
	for _, tt := range []struct {
		name  string
		setup func(t *testing.T, st reassemble.Store)
		fails bool
	}{
		{"an input missing", func(t *testing.T, st reassemble.Store) {
			put(t, st, spliced(t, st, splice.ID, x, blob(t, st, x[:cut]), missing(st, x[cut:])))
			other(t, st)
		}, false},
		{"an input's input missing", func(t *testing.T, st reassemble.Store) {
			tail := put(t, st, spliced(t, st, splice.ID, x[cut:], blob(t, st, x[cut:cut+300]), missing(st, x[cut+300:])))
			put(t, st, spliced(t, st, splice.ID, x, blob(t, st, x[:cut]), tail))
			other(t, st)
		}, false},
		{"an input's first option's missing", func(t *testing.T, st reassemble.Store) {
			put(t, st, spliced(t, st, splice.ID, x[cut:], blob(t, st, x[cut:cut+300]), missing(st, x[cut+300:])))
			tail := put(t, st, spliced(t, st, cat, x[cut:], blob(t, st, x[cut:cut+9]), blob(t, st, x[cut+9:])))
			put(t, st, spliced(t, st, splice.ID, x, blob(t, st, x[:cut]), tail))
		}, false},
		{"an input of an op building no ranges missing", func(t *testing.T, st reassemble.Store) {
			put(t, st, spliced(t, st, cat, x[cut:], blob(t, st, x[cut:cut+200<<10]), missing(st, x[cut+200<<10:])))
			tail := put(t, st, spliced(t, st, cat, x[cut:], blob(t, st, x[cut:cut+9]), blob(t, st, x[cut+9:cut+99]), blob(t, st, x[cut+99:])))
			put(t, st, spliced(t, st, splice.ID, x, blob(t, st, x[:cut]), tail))
		}, false},
		{"a cycle", func(t *testing.T, st reassemble.Store) {
			whole := append(bytes.Clone(x), "tail"...)
			c := missing(st, whole)
			mid := missing(st, whole[:len(x)+2])
			seg := func(r *reassemble.Recipe, n int64) *reassemble.Recipe {
				r.Params, _ = json.Marshal(splice.Params{Segments: []splice.Segment{{0, 0, n}}})
				return r
			}
			put(t, st, seg(spliced(t, st, splice.ID, x, mid), n))
			put(t, st, seg(spliced(t, st, splice.ID, whole[:len(x)+2], c), n+2))
			put(t, st, spliced(t, st, splice.ID, whole, missing(st, x), blob(t, st, []byte("tail"))))
			other(t, st)
		}, false},
		{"provisional, its input missing: not disproven", func(t *testing.T, st reassemble.Store) {
			blob(t, st, x)
			r := spliced(t, st, splice.ID, x, blob(t, st, x[:cut]), missing(st, x[cut:]))
			put(t, st, r)
			id, err := r.ID()
			if err != nil {
				t.Fatal(err)
			}
			if err := st.AddNote("provisional", []string{r.Target.ID.String() + " " + id.String()}); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"no other option", func(t *testing.T, st reassemble.Store) {
			put(t, st, spliced(t, st, splice.ID, x, blob(t, st, x[:cut]), missing(st, x[cut:])))
		}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			reg := planRegistry(t)
			// Its range table, recorded as if it had been read whole before.
			tmp := reassemble.New(st, reg) // not newArchive: objects are deleted under it
			t.Cleanup(func() { tmp.Close() })
			d, err := tmp.Ingest(context.Background(), bytes.NewReader(x), reassemble.Hint{})
			if err != nil {
				t.Fatal(err)
			}
			if err := st.TrashBlob(d.ID, "test"); err != nil {
				t.Fatal(err)
			}
			tt.setup(t, st)
			before, err := st.Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, rg := range [][2]int64{{0, 10}, {cut - 10, 20}, {n - 10, 10}, {0, n}} {
				part := d.ID
				if rg[1] < n {
					part = cutFrom(t, st, x, rg[0], rg[1])
				}
				for _, m := range partReads {
					// Each by an archive that has planned nothing, then by one that has.
					a := reassemble.New(st, reg) // not newArchive: objects are deleted under it
					t.Cleanup(func() { a.Close() })
					for range 2 {
						got, err := m.read(a, d.ID, n, part, rg[0], rg[1])
						if tt.fails && rg[0]+rg[1] > cut {
							if u := (*reassemble.UnbuildableError)(nil); !errors.As(err, &u) {
								t.Errorf("%s [%d, +%d): %v, want an UnbuildableError", m.name, rg[0], rg[1], err)
							}
						} else if !tt.fails && (err != nil || !bytes.Equal(got, x[rg[0]:rg[0]+rg[1]])) {
							t.Errorf("%s [%d, +%d): %d bytes, %v", m.name, rg[0], rg[1], len(got), err)
						}
					}
				}
			}
			if after, _ := st.Recipes(d.ID); len(after) != len(before) {
				t.Errorf("%d recipes left of %d", len(after), len(before))
			}
		})
	}
}

// A reader that leaves while its object is planned stops the plan, and lets the next have
// its turn.
func TestPlanCancelled(t *testing.T) {
	st := memstore.New()
	reg := planRegistry(t)
	body := []byte("0")
	d := putBlob(t, st, body)
	for i := range 50 { // a chain: a lookup a level
		body = fmt.Appendf(body, "%d", i)
		r := spliced(t, st, catOp{}.ID(), body, reassemble.RefTo(d.ID, d.Size), reassemble.InputSpec{Data: fmt.Append(nil, i)})
		if _, err := st.PutRecipe(r); err != nil {
			t.Fatal(err)
		}
		d.ID, d.Size = r.Target.ID, r.Target.Size
	}
	for _, tt := range []struct {
		name string
		read func(a *reassemble.Archive, ctx context.Context) error
	}{
		{"open", func(a *reassemble.Archive, ctx context.Context) error {
			r, _, err := a.Open(ctx, d.ID)
			if err == nil {
				r.Close()
			}
			return err
		}},
		{"range", func(a *reassemble.Archive, ctx context.Context) error {
			r, err := a.OpenRange(ctx, d.ID, 0, 1)
			if err == nil {
				_, err = io.ReadAll(r)
				r.Close()
			}
			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ps := newPlanStore(st)
			a := newArchive(t, ps, reg, reassemble.WithPlanCache(0))
			for range 8 { // twice the turns there are
				ctx, cancel := context.WithCancel(context.Background())
				ps.looked, ps.before = 0, cancel
				if err := tt.read(a, ctx); !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "cannot be built") {
					t.Fatalf("cancelled: %v", err)
				}
				if ps.looked > 2 {
					t.Errorf("%d objects looked up after the reader left", ps.looked)
				}
			}
			ps.before = nil
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := tt.read(a, ctx); err != nil {
				t.Errorf("after them: %v", err)
			}
		})
	}
}

// The head of an object whose rest has been read is read from the same build: one planned by then
// may be from children held for the object, which are read through it.
func TestHeadAfterRest(t *testing.T) {
	st := memstore.New()
	a := reassemble.New(st, planRegistry(t))
	defer a.Close()
	whole := planNoise(1, 1<<20)
	if _, err := a.Ingest(context.Background(), bytes.NewReader(whole), reassemble.Hint{}); err != nil {
		t.Fatal(err)
	}
	const off, n = 1000, 300 << 10
	head := make([]byte, 100)
	apart, err := reassemble.ReadBuiltBack(context.Background(), a, cutFrom(t, st, whole, off, n), n, head)
	if err != nil || apart || !bytes.Equal(head, whole[off:off+100]) {
		t.Errorf("built apart %v, exact %v, %v", apart, bytes.Equal(head, whole[off:off+100]), err)
	}
}
