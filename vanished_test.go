package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// pauseOp joins its inputs, read as params say, calling what is registered under the name
// they give once, between the first and the rest.
type pauseOp struct {
	mu sync.Mutex
	do map[string]func()
}

type pauseParams struct{ Name, Read string }

func (*pauseOp) ID() reassemble.OpID        { return reassemble.OpID{Name: "pause", Version: 1} }
func (*pauseOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1e9} }
func (*pauseOp) Check(_ json.RawMessage, inputs []int64, size int64) error {
	return catOp{}.Check(nil, inputs, size)
}
func (o *pauseOp) Build(_ context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, _ int64, w io.Writer) error {
	var p pauseParams
	if err := json.Unmarshal(params, &p); err != nil {
		return err
	}
	for i, in := range inputs {
		if i == 1 {
			o.mu.Lock()
			do := o.do[p.Name]
			delete(o.do, p.Name)
			o.mu.Unlock()
			if do != nil {
				do()
			}
		}
		var r io.Reader
		switch p.Read {
		case "at":
			ra, err := in.ReaderAt()
			if err != nil {
				return err
			}
			r = io.NewSectionReader(ra, 0, in.Size())
		case "range":
			a, err := in.OpenRange(0, in.Size()/2)
			if err != nil {
				return err
			}
			defer a.Close()
			b, err := in.OpenRange(in.Size()/2, in.Size())
			if err != nil {
				return err
			}
			defer b.Close()
			r = io.MultiReader(a, b)
		default:
			rc, err := in.Open()
			if err != nil {
				return err
			}
			defer rc.Close()
			r = rc
		}
		if _, err := io.Copy(w, r); err != nil {
			return err
		}
	}
	return nil
}

func eachPlanStore(t *testing.T, fn func(*testing.T, reassemble.Store)) {
	t.Run("memstore", func(t *testing.T) { fn(t, memstore.New()) })
	t.Run("fsstore", func(t *testing.T) {
		st, err := fsstore.Init(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		fn(t, st)
	})
}

// wholeReads are the ways an object is read to its end.
var wholeReads = []struct {
	name string
	read func(*reassemble.Archive, reassemble.Digests) ([]byte, error)
}{
	{"Build", func(a *reassemble.Archive, d reassemble.Digests) ([]byte, error) {
		var b bytes.Buffer
		err := a.Build(context.Background(), d.ID, &b)
		return b.Bytes(), err
	}},
	{"Open", func(a *reassemble.Archive, d reassemble.Digests) ([]byte, error) {
		r, _, err := a.Open(context.Background(), d.ID)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return io.ReadAll(r)
	}},
	{"OpenRange", func(a *reassemble.Archive, d reassemble.Digests) ([]byte, error) { return readAt(a, d.ID, 0, d.Size) }},
	{"Verify", func(a *reassemble.Archive, d reassemble.Digests) ([]byte, error) {
		_, err := a.Verify(context.Background(), d.ID, false)
		return nil, err
	}},
}

// TestPlannedBlobsVanish: what a build planned to read is replaced, as pack, a redo and GC
// do, once it is under way: it goes on with what there is instead.
func TestPlannedBlobsVanish(t *testing.T) {
	// Of more than a range group each, so that a range is not of one built whole.
	const size = 300 << 10
	part := func(i int) []byte { return planNoise(uint64(i), size) }
	type store struct {
		t   *testing.T
		st  reassemble.Store
		op  *pauseOp
		how string
	}
	ref := func(b []byte) reassemble.InputSpec {
		return reassemble.RefTo(reassemble.HashBLAKE3.Sum(b), int64(len(b)))
	}
	put := func(s store, r *reassemble.Recipe) reassemble.Hash {
		id, err := s.st.PutRecipe(r)
		if err != nil {
			s.t.Error(err)
		}
		return id
	}
	paused := func(s store, name string, parts ...[]byte) reassemble.Hash {
		var in []reassemble.InputSpec
		for _, p := range parts {
			in = append(in, ref(p))
		}
		r := spliced(s.t, s.st, (*pauseOp)(nil).ID(), slices.Concat(parts...), in...)
		r.Params, _ = json.Marshal(pauseParams{name, s.how})
		return put(s, r)
	}
	// delta is b as a splice of all but the end of base, and its own.
	delta := func(s store, b, base []byte) {
		p, _ := json.Marshal(splice.Params{Segments: []splice.Segment{{0, 0, size - 100}, {1, 0, 100}}})
		r := spliced(s.t, s.st, splice.ID, b, ref(base), reassemble.InputSpec{Data: b[size-100:]})
		r.Params = p
		put(s, r)
	}
	like := func(b []byte, i int) []byte { return slices.Concat(b[:size-100], part(i)[size-100:]) }
	del := func(s store, b []byte) {
		if err := s.st.TrashBlob(ref(b).Ref.ID, "test"); err != nil {
			s.t.Error(err)
		}
	}
	// lose removes b's file, which the store still lists; of one without files, its blob.
	lose := func(s store, b []byte) {
		fs, ok := s.st.(*fsstore.Store)
		if !ok {
			del(s, b)
			return
		}
		path, _, err := fs.BlobFile(ref(b).Ref.ID)
		if err == nil {
			err = os.Remove(path)
		}
		if err != nil {
			s.t.Error(err)
		}
	}
	drop := func(s store, b []byte, id reassemble.Hash) {
		if err := s.st.TrashRecipe(ref(b).Ref.ID, id, "test"); err != nil {
			s.t.Error(err)
		}
	}
	a, b, c, d := part(1), part(2), part(3), part(4)
	ab := slices.Concat(a, b)
	for _, tt := range []struct {
		name string
		body []byte
		set  func(s store)
		gone []byte // not to be had any more
	}{
		{name: "a delta", body: ab, set: func(s store) {
			paused(s, "top", a, b)
			s.op.do["top"] = func() { base := like(b, 5); putBlob(s.t, s.st, base); delta(s, b, base); del(s, b) }
		}},
		{name: "a delta of a delta", body: ab, set: func(s store) {
			paused(s, "top", a, b)
			s.op.do["top"] = func() {
				base, below := like(b, 5), like(b, 6)
				putBlob(s.t, s.st, below)
				delta(s, base, below)
				delta(s, b, base)
				del(s, b)
			}
		}},
		{name: "a base replaced once planned again", body: slices.Concat(a, c, d), set: func(s store) {
			putBlob(s.t, s.st, slices.Concat(c, d))
			paused(s, "top", a, slices.Concat(c, d))
			s.op.do["top"] = func() { paused(s, "inner", c, d); del(s, slices.Concat(c, d)) }
			s.op.do["inner"] = func() { base := like(d, 5); putBlob(s.t, s.st, base); delta(s, d, base); del(s, d) }
		}},
		{name: "its recipe, half read, and what that read", body: slices.Concat(a, c, d), set: func(s store) {
			paused(s, "top", a, slices.Concat(c, d))
			id := paused(s, "inner", c, d)
			s.op.do["inner"] = func() {
				base := planNoise(9, 10)
				all := slices.Concat(c, d)
				putBlob(s.t, s.st, slices.Concat(base, all))
				r := spliced(s.t, s.st, splice.ID, all, ref(slices.Concat(base, all)))
				r.Params, _ = json.Marshal(splice.Params{Segments: []splice.Segment{{0, 10, int64(len(all))}}})
				put(s, r)
				drop(s, all, id)
				del(s, c)
				del(s, d)
			}
		}},
		{name: "the object's own recipe, and what that read", body: ab, set: func(s store) {
			id := paused(s, "top", a, b)
			s.op.do["top"] = func() {
				putBlob(s.t, s.st, ab[:size/2])
				putBlob(s.t, s.st, ab[size/2:])
				put(s, spliced(s.t, s.st, splice.ID, ab, ref(ab[:size/2]), ref(ab[size/2:])))
				drop(s, ab, id)
				del(s, a)
				del(s, b)
			}
		}},
		{name: "built only from what it is an input of", body: ab, set: func(s store) {
			paused(s, "top", a, b)
			s.op.do["top"] = func() {
				putBlob(s.t, s.st, ab[:size/2])
				putBlob(s.t, s.st, ab[size/2:])
				put(s, spliced(s.t, s.st, splice.ID, ab, ref(ab[:size/2]), ref(ab[size/2:])))
				r := spliced(s.t, s.st, splice.ID, b, ref(ab))
				r.Params, _ = json.Marshal(splice.Params{Segments: []splice.Segment{{0, size, size}}})
				put(s, r)
				del(s, b)
			}
		}},
		{name: "lost from disk, with a recipe", body: ab, set: func(s store) {
			base := like(b, 5)
			putBlob(s.t, s.st, base)
			delta(s, b, base)
			paused(s, "top", a, b)
			s.op.do["top"] = func() { lose(s, b) }
		}},
		{name: "lost from disk", body: ab, gone: b, set: func(s store) {
			paused(s, "top", a, b)
			s.op.do["top"] = func() { lose(s, b) }
		}},
		{name: "nothing builds it", body: ab, gone: b, set: func(s store) {
			paused(s, "top", a, b)
			s.op.do["top"] = func() { del(s, b) }
		}},
	} {
		for _, how := range []string{"open", "at", "range"} {
			for _, read := range wholeReads {
				t.Run(fmt.Sprintf("%s/%s/%s", tt.name, how, read.name), func(t *testing.T) {
					t.Parallel()
					eachPlanStore(t, func(t *testing.T, st reassemble.Store) {
						s := store{t, st, &pauseOp{do: map[string]func(){}}, how}
						reg := planRegistry(t)
						if err := reg.RegisterOp(s.op); err != nil {
							t.Fatal(err)
						}
						for _, p := range [][]byte{a, b, c, d} {
							putBlob(t, st, p)
						}
						ar := reassemble.New(st, reg, reassemble.WithBuildCache(0)) // which may have what is replaced
						defer ar.Close()
						want := st.Identity().Digests(tt.body)
						tt.set(s)
						if read.name == "OpenRange" { // its range table, or it is built whole to take it
							do := s.op.do
							s.op.do = nil
							if _, err := ar.Verify(context.Background(), want.ID, false); err != nil {
								t.Fatal(err)
							}
							s.op.do = do
						}
						got, err := read.read(ar, want)
						if len(s.op.do) > 0 {
							t.Fatalf("never replaced: %v", s.op.do)
						}
						if tt.gone != nil {
							if !errors.Is(err, reassemble.ErrNotFound) || !strings.Contains(err.Error(), ref(tt.gone).Ref.ID.String()) {
								t.Fatalf("got %v, want not found, naming %s", err, ref(tt.gone).Ref.ID)
							}
							return
						}
						if err != nil {
							t.Fatal(err)
						}
						if read.name != "Verify" && !bytes.Equal(got, tt.body) {
							t.Fatalf("%d bytes, not the object's %d", len(got), len(tt.body))
						}
					})
				})
			}
		}
	}
}

// TestVerifyBesidePack verifies containers of files alike over and over while pack turns the
// files into deltas of each other: none fails.
func TestVerifyBesidePack(t *testing.T) {
	eachPlanStore(t, func(t *testing.T, st reassemble.Store) {
		ctx := context.Background()
		reg := planRegistry(t)
		reg.SetDiffer(spliceDiffer{})
		var tops []reassemble.Hash
		for i := range 60 {
			base := planNoise(uint64(i), 8<<10)
			var body []byte
			var parts []reassemble.InputSpec
			for j := range 8 {
				b := append(slices.Clone(base), planNoise(uint64(1000+100*i+j), 64)...)
				d := putBlob(t, st, b)
				if err := st.AddPath(fmt.Sprintf("d%d/f", i), d.ID); err != nil {
					t.Fatal(err)
				}
				body, parts = append(body, b...), append(parts, reassemble.RefTo(d.ID, d.Size))
			}
			op := splice.ID
			if i%2 == 0 {
				op = catOp{}.ID()
			}
			r := spliced(t, st, op, body, parts...)
			if _, err := st.PutRecipe(r); err != nil {
				t.Fatal(err)
			}
			tops = append(tops, r.Target.ID)
		}
		packer := newArchive(t, st, reg, reassemble.WithConcurrency(4), reassemble.WithDeltaMin(1))
		reader := newArchive(t, st, reg)
		done := make(chan error, 1)
		go func() {
			rep, err := packer.Pack(ctx)
			if err == nil && rep.Deltas == 0 {
				err = fmt.Errorf("packed nothing: %+v", rep)
			}
			done <- err
		}()
		for packed := false; !packed; {
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
				packed = true
			default:
			}
			if err := reader.VerifyAll(ctx, tops, false, 8, func(h reassemble.Hash, err error) {
				if err != nil {
					t.Errorf("%s: %v", h, err)
				}
			}); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// lostOp is catOp, not finding what it reads until found.
type lostOp struct{ found atomic.Bool }

func (*lostOp) ID() reassemble.OpID        { return reassemble.OpID{Name: "lost", Version: 1} }
func (*lostOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1e9} }
func (*lostOp) Check(_ json.RawMessage, inputs []int64, size int64) error {
	return catOp{}.Check(nil, inputs, size)
}
func (o *lostOp) Build(ctx context.Context, env reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	if !o.found.Load() {
		return fmt.Errorf("an input: %w", reassemble.ErrNotFound)
	}
	return catOp{}.Build(ctx, env, nil, inputs, size, w)
}

// TestNotFoundDisprovesNothing: a provisional recipe whose build did not find what it reads,
// though that is stored, is left to be proven later.
func TestNotFoundDisprovesNothing(t *testing.T) {
	body := append([]byte("OBJ"), planNoise(1, 600<<10)...)
	for _, read := range append(slices.Clone(wholeReads), struct {
		name string
		read func(*reassemble.Archive, reassemble.Digests) ([]byte, error)
	}{"Prove", func(a *reassemble.Archive, d reassemble.Digests) ([]byte, error) {
		if _, err := a.Prove(context.Background()); !errors.Is(err, reassemble.ErrNotFound) {
			return nil, fmt.Errorf("prove: got %v, want not found", err)
		}
		return body, nil
	}}) {
		t.Run(read.name, func(t *testing.T) {
			ctx := context.Background()
			reg, op := planRegistry(t), &lostOp{}
			if err := reg.RegisterOp(op); err != nil {
				t.Fatal(err)
			}
			if err := reg.RegisterAnalyzer(proposeAna{func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
				if o.Size() != int64(len(body)) {
					return nil, nil
				}
				held := emit.HoldForProof(o.Size())
				in, err := emit.Child(bytes.NewReader(body[:len(body)-10]), reassemble.Hint{})
				if err != nil {
					return nil, err
				}
				tail, err := emit.Data(body[len(body)-10:])
				return &reassemble.Proposal{Op: op.ID(), Params: struct{}{}, Inputs: []reassemble.InputSpec{in, tail}, Provisional: held}, err
			}}, 0); err != nil {
				t.Fatal(err)
			}
			a := newArchive(t, memstore.New(), reg, reassemble.WithProofHold(1<<20), reassemble.WithIngestProofs(false))
			d, err := a.Ingest(ctx, bytes.NewReader(body), reassemble.Hint{})
			if err != nil {
				t.Fatal(err)
			}
			held := func(want int) {
				t.Helper()
				if st, err := a.Stats(ctx); err != nil || st.Provisional != want || len(st.Recipes) != 1 {
					t.Fatalf("%d provisional, recipes %v, %v; want %d, of 1", st.Provisional, st.Recipes, err, want)
				}
			}
			held(1)
			if got, err := read.read(a, d); err != nil || read.name != "Verify" && !bytes.Equal(got, body) {
				t.Fatalf("%d bytes, %v", len(got), err)
			}
			held(1)
			op.found.Store(true)
			if _, err := a.Prove(ctx); err != nil {
				t.Fatal(err)
			}
			held(0)
		})
	}
}
