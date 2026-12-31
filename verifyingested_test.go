package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// negateOp gives its input with every bit turned over, noting the first byte of each it builds.
type negateOp struct {
	mu    sync.Mutex
	built []byte
}

func (*negateOp) ID() reassemble.OpID                         { return reassemble.OpID{Name: "negate", Version: 1} }
func (*negateOp) Estimate() reassemble.Speed                  { return reassemble.Speed{Throughput: 1 << 30} }
func (*negateOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (o *negateOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, in []reassemble.Input, _ int64, w io.Writer) error {
	r, err := in[0].Open()
	if err != nil {
		return err
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	b = flipped(b)
	o.mu.Lock()
	o.built = append(o.built, b[0])
	o.mu.Unlock()
	_, err = w.Write(b)
	return err
}

func (o *negateOp) take() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	slices.Sort(o.built)
	s := string(o.built)
	o.built = nil
	return s
}

func flipped(b []byte) []byte {
	b = slices.Clone(b)
	for i := range b {
		b[i] = ^b[i]
	}
	return b
}

// purgedStore finds in trash what is purged before it is read.
type purgedStore struct{ *memstore.Store }

func (purgedStore) OpenTrashed(h reassemble.Hash) (reassemble.Blob, error) {
	return nil, reassemble.ErrNotFound
}

// TestVerifyIngested verifies an object of p, made from q, made from r in two halves the same. p's
// recipe is provisional or not, and q may be in trash too: only what is not proven is built, and what
// it is built from is read where it is cheapest.
func TestVerifyIngested(t *testing.T) {
	const size = 2 << 20
	p := bytes.Repeat([]byte("p"), size)
	q := flipped(p)
	half, r := q[:size/2], p[:size/2]
	type world struct {
		*memstore.Store
		t *testing.T
	}
	trash := func(w world, d reassemble.Digests, b []byte, why reassemble.Reason) {
		f, err := w.CreateTemp()
		if err != nil {
			w.t.Fatal(err)
		}
		f.Write(b)
		if err := errors.Join(w.AdoptBlob(f, d), w.TrashBlob(d.ID, why)); err != nil {
			w.t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name        string
		provisional bool
		change      func(w world, p, q, r reassemble.Digests)
		purged      bool
		built       string // the first byte of each object built but the splices: p, or 0x8f, q's half
		stays       bool   // p's bytes stay stored, its recipe wrong
		wantErr     string
	}{
		{name: "proven"},
		{name: "proven, a blob lost", change: func(w world, _, _, r reassemble.Digests) { w.TrashBlob(r.ID, "test") }, wantErr: "cannot be built"},
		{name: "provisional", provisional: true, built: "p\x8f"},
		{name: "provisional, its input in trash", provisional: true, change: func(w world, _, dq, _ reassemble.Digests) { trash(w, dq, q, "packed") }, built: "p"},
		{name: "provisional, its input in trash until read", provisional: true, purged: true, change: func(w world, _, dq, _ reassemble.Digests) { trash(w, dq, q, "packed") }, built: "p\x8f"},
		{name: "provisional, its input in trash damaged", provisional: true, change: func(w world, _, dq, _ reassemble.Digests) { trash(w, dq, make([]byte, size), "damaged") }, built: "p\x8f"},
		{name: "provisional, its input in trash replaced", provisional: true, change: func(w world, _, dq, _ reassemble.Digests) { trash(w, dq, make([]byte, size), "replaced") }, built: "p\x8f"},
		{name: "provisional, its input in trash cut short", provisional: true, change: func(w world, _, dq, _ reassemble.Digests) { trash(w, dq, q[:size-1], "packed") }, built: "p\x8f"},
		// Read from trash it would prove the recipe, and p's bytes go for what a purge takes away.
		{name: "provisional, its input in trash alone", provisional: true, change: func(w world, _, dq, r reassemble.Digests) {
			trash(w, dq, q, "packed")
			w.TrashBlob(r.ID, "test")
		}, stays: true},
		{name: "in trash alone", change: func(w world, dp, _, r reassemble.Digests) {
			trash(w, dp, p, "packed")
			w.TrashBlob(r.ID, "test")
		}, wantErr: "cannot be built"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st, op := memstore.New(), &negateOp{}
			reg := reassemble.NewRegistry()
			if err := errors.Join(reg.RegisterOp(op), reg.RegisterOp(splice.Op{})); err != nil {
				t.Fatal(err)
			}
			digests := st.Identity().Digests
			put := func(target reassemble.Digests, op, params string, in ...reassemble.Digests) reassemble.Hash {
				rec := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(target), Op: op, Params: json.RawMessage(params)}
				for _, d := range in {
					rec.Inputs = append(rec.Inputs, reassemble.RefTo(d.ID, d.Size))
				}
				if _, err := st.PutRecipe(rec); err != nil {
					t.Fatal(err)
				}
				id, err := rec.ID()
				if err != nil {
					t.Fatal(err)
				}
				return id
			}
			dp, dq, dhalf, dr := digests(p), digests(q), digests(half), st.PutBlob(r)
			whole := append(slices.Clone(p), p...)
			dw := digests(whole)
			put(dhalf, "negate@1", "{}", dr)
			put(dq, "splice@1", `{"segments":[[0,0,1048576],[0,0,1048576]]}`, dhalf)
			rec := put(dp, "negate@1", "{}", dq)
			put(dw, "splice@1", `{"segments":[[0,0,2097152],[0,0,2097152]]}`, dp)
			if tt.provisional {
				st.PutBlob(p)
				if err := st.AddNote("provisional", []string{dp.ID.String() + " " + rec.String()}); err != nil {
					t.Fatal(err)
				}
			}
			if tt.change != nil {
				tt.change(world{st, t}, dp, dq, dr)
			}
			var s reassemble.Store = st
			if tt.purged {
				s = purgedStore{st}
			}
			a := reassemble.New(s, reg) // not newArchive: some leave what cannot be built
			defer a.Close()

			d, err := a.VerifyIngested(t.Context(), dw.ID)
			if tt.wantErr == "" && (err != nil || d != dw) || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("%v, error %v, want %q", d, err, tt.wantErr)
			}
			if got := op.take(); got != tt.built {
				t.Errorf("built %q, want %q", got, tt.built)
			}
			if _, err := st.BlobSize(dp.ID); (err == nil) != tt.stays {
				t.Errorf("p's bytes: %v, want them stored %v", err, tt.stays)
			}
			if notes, _ := st.Note("provisional"); !tt.stays && len(notes) != 0 {
				t.Errorf("still provisional: %v", notes)
			}
			if got := a.Tasks(); len(got) != 0 {
				t.Errorf("left: %+v", got)
			}
		})
	}
}

func until(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never happened")
		}
	}
}

// TestVerifyIngestedShown: what is proven is shown at its place in the file, as a check, and the rest as
// proven before; the file is not done until all are.
func TestVerifyIngestedShown(t *testing.T) {
	const size = 1 << 20
	st, op := memstore.New(), &negateOp{}
	reg := reassemble.NewRegistry()
	if err := errors.Join(reg.RegisterOp(op), reg.RegisterOp(splice.Op{})); err != nil {
		t.Fatal(err)
	}
	digests := st.Identity().Digests
	put := func(d reassemble.Digests, op, params string, in ...reassemble.Digests) string {
		rec := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(d), Op: op, Params: json.RawMessage(params)}
		for _, d := range in {
			rec.Inputs = append(rec.Inputs, reassemble.RefTo(d.ID, d.Size))
		}
		if _, err := st.PutRecipe(rec); err != nil {
			t.Fatal(err)
		}
		id, err := rec.ID()
		if err != nil {
			t.Fatal(err)
		}
		return id.String()
	}
	gap := bytes.Repeat([]byte("-"), size)
	whole, in := slices.Clone(gap), []reassemble.Digests{st.PutBlob(gap)}
	for _, c := range []string{"a", "b"} {
		b := bytes.Repeat([]byte(c), size)
		d := st.PutBlob(b)
		if err := st.AddNote("provisional", []string{d.ID.String() + " " + put(d, "negate@1", "{}", st.PutBlob(flipped(b)))}); err != nil {
			t.Fatal(err)
		}
		whole, in = append(whole, b...), append(in, d)
	}
	dw := digests(whole)
	put(dw, "splice@1", `{"segments":[[0,0,1048576],[1,0,1048576],[2,0,1048576]]}`, in...)

	var a *reassemble.Archive
	var mu sync.Mutex
	var kinds []string
	var last []reassemble.TaskChunks
	var before *reassemble.Checks
	a = reassemble.New(st, reg, reassemble.WithProgressMin(1), reassemble.WithObserver(func(e reassemble.Event) {
		switch e := e.(type) {
		case reassemble.TaskStarted:
			mu.Lock()
			defer mu.Unlock()
			if k := e.Status.Kind; k == "check" || k == "alias" {
				kinds = append(kinds, k+" "+e.Status.Name)
			}
			if e.Status.Kind == "check" && before == nil {
				for _, o := range a.Ops() {
					for _, p := range o.Parts {
						if p.Checks != nil {
							before = p.Checks
						}
					}
				}
			}
		case reassemble.TaskEnded:
			if e.Status.Kind == "verifying" {
				return
			}
			if e.Status.Kind == "proving" {
				mu.Lock()
				defer mu.Unlock()
				last = a.Chunks(nil)
			}
		}
	}))
	defer a.Close()
	job := a.StartStages(t.Context(), "verifying", "x", dw.Size)
	_, err := a.VerifyIngested(job.In(0), dw.ID)
	job.End(err)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(kinds, []string{"check negate@1", "check negate@1"}) {
		t.Errorf("shown as %q", kinds)
	}
	if before == nil || before.Total != 2 {
		t.Errorf("checks %+v, want 2 in all", before)
	}
	var at []int64
	for _, c := range last {
		if c.Kind == "check" {
			at = append(at, c.At, c.Len)
		}
		if c.Kind == "proving" && !slices.Equal(c.States, []reassemble.ChunkState{reassemble.ChunkReused, reassemble.ChunkDone, reassemble.ChunkDone}) {
			t.Errorf("chunks %v at the end", c.States)
		}
	}
	if len(at) == 4 && at[0] > at[2] {
		at = []int64{at[2], at[3], at[0], at[1]}
	}
	if !slices.Equal(at, []int64{size, size, 2 * size, size}) {
		t.Errorf("checks shown at %v", at)
	}
}
