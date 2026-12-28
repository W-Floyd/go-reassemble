package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// haltOp copies its one input in pieces of odd sizes, calling at once it has written past
// haltAt bytes of the object, and notes where each build of it started.
type haltOp struct {
	name   string
	haltAt int64
	at     func()
	mu     sync.Mutex
	starts []int64
}

func (o *haltOp) ID() reassemble.OpID                       { return reassemble.OpID{Name: o.name, Version: 1} }
func (*haltOp) Estimate() reassemble.Speed                  { return reassemble.Speed{Throughput: 1 << 20} }
func (*haltOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (o *haltOp) write(in reassemble.Input, off, n int64, w io.Writer) error {
	o.mu.Lock()
	o.starts = append(o.starts, off)
	o.mu.Unlock()
	r, err := in.OpenRange(off, n)
	if err != nil {
		return err
	}
	defer r.Close()
	b := make([]byte, 100_003)
	for end := off + n; off < end; {
		p := b[:min(int64(len(b)), end-off)]
		if off < o.haltAt { // a piece ends there
			p = p[:min(int64(len(p)), o.haltAt-off)]
		}
		if _, err := io.ReadFull(r, p); err != nil {
			return err
		}
		if _, err := w.Write(p); err != nil {
			return err
		}
		if off += int64(len(p)); off == o.haltAt && o.at != nil {
			o.at()
		}
	}
	return nil
}

func (o *haltOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, in []reassemble.Input, size int64, w io.Writer) error {
	return o.write(in[0], 0, size, w)
}

type rangedHaltOp struct{ haltOp }

func (o *rangedHaltOp) BuildRange(_ context.Context, _ reassemble.Env, _ json.RawMessage, in []reassemble.Input, _, off, n int64, w io.Writer) error {
	return o.write(in[0], off, n, w)
}

// parallelOp is a Ranged op better built whole.
type parallelOp struct{ rangedHaltOp }

func (*parallelOp) Parallel() string { return "" }

// TestAliasCheckpoint stops the hashing of an object partway, reopens the store, and
// finishes: from where it stopped if the checkpoint can be used, else from the start, with
// every kind as an uninterrupted run gives it, and no journal left.
func TestAliasCheckpoint(t *testing.T) {
	const mib = 1 << 20
	all := reassemble.AllAliasKinds()
	some := []reassemble.DigestKind{reassemble.KindMD5, reassemble.KindDropbox}
	files := func(t *testing.T, dir string) []string {
		fs, err := filepath.Glob(filepath.Join(dir, "resume", "alias-*"))
		if err != nil {
			t.Fatal(err)
		}
		return fs
	}
	flip := func(t *testing.T, name string) {
		b, err := os.ReadFile(name)
		if err != nil || len(b) == 0 {
			t.Fatal(name, len(b), err)
		}
		b[len(b)/2] ^= 1
		if err := os.WriteFile(name, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	type edit = func(version *int, states [][]byte)
	for _, tt := range []struct {
		name          string
		id            reassemble.HashAlgo
		op            string // ranged, whole, or none: a blob, stopped as it is read from known bytes
		haltAt        int64
		before, after []reassemble.DigestKind // nil: all
		crash         bool                    // stopped with only what was journaled as it went
		damage        func(t *testing.T, files []string)
		edit          edit
		want          int64 // where hashing went on; -1: from there, then from the start
	}{
		{name: "in the first piece", op: "ranged", haltAt: 1, want: 1},
		{name: "inside a group and a block", op: "ranged", haltAt: 5*mib + 12_345, want: 5*mib + 12_345},
		{name: "at a block's end", op: "ranged", haltAt: 8 * mib, want: 8 * mib},
		{name: "inside a second part", op: "ranged", haltAt: 17*mib + 7, want: 17*mib + 7},
		{name: "at the end", op: "ranged", haltAt: 20*mib + 77},
		{name: "sha256 store", id: reassemble.HashSHA256, op: "ranged", haltAt: 9*mib + 1, want: 9*mib + 1},
		{name: "an op not ranged", op: "whole", haltAt: 9*mib + 1, want: 9*mib + 1},
		{name: "known bytes", haltAt: 9 * mib, want: 9 * mib},
		{name: "fewer kinds wanted", op: "ranged", haltAt: 9 * mib, after: some, want: 9 * mib},
		{name: "more kinds wanted", op: "ranged", haltAt: 9 * mib, before: some, want: 0},
		{name: "crashed", op: "ranged", haltAt: 9*mib + 5, crash: true, want: 9*mib + 5},
		{name: "one record corrupted", op: "ranged", haltAt: 200_006, crash: true, want: 100_003, damage: func(t *testing.T, fs []string) {
			flip(t, fs[1]) // the second written
		}},
		{name: "both records corrupted", op: "ranged", haltAt: 9 * mib, crash: true, damage: func(t *testing.T, fs []string) {
			flip(t, fs[0])
			flip(t, fs[1])
		}},
		{name: "another version", op: "ranged", haltAt: 9 * mib, edit: func(v *int, _ [][]byte) { *v++ }},
		{name: "malformed states", op: "ranged", haltAt: 9 * mib, edit: func(_ *int, s [][]byte) {
			for i := range s {
				s[i] = s[i][:len(s[i])/2]
			}
		}},
		// Whole, but of other bytes: only the identity hash tells.
		{name: "states wrong", op: "ranged", haltAt: 9 * mib, want: -1, edit: func(_ *int, s [][]byte) { s[0][len(s[0])/2] ^= 1 }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.id == "" {
				tt.id = reassemble.HashBLAKE3
			}
			body := planNoise(7, 20*mib+77)
			size := int64(len(body))
			every := time.Hour
			if tt.crash {
				every = 0
			}
			defer reassemble.SetAliasCheckpoint(mib, every)()

			ranged, whole := &rangedHaltOp{haltOp{name: "ranged"}}, &haltOp{name: "whole"}
			reg := reassemble.NewRegistry()
			for _, op := range []reassemble.Op{ranged, whole} {
				if err := reg.RegisterOp(op); err != nil {
					t.Fatal(err)
				}
			}
			dir := t.TempDir()
			st, err := fsstore.InitWith(dir, fsstore.Settings{Hash: tt.id, Aliases: []reassemble.DigestKind{}, OptionalAliases: []reassemble.DigestKind{}})
			if err != nil {
				t.Fatal(err)
			}
			h := tt.id.Sum(body)
			op := &ranged.haltOp
			switch tt.op {
			case "":
				putBlob(t, st, body)
			default:
				if tt.op == "whole" {
					op = whole
				}
				// Stored as another object, so the recipe is what builds it.
				in := putBlob(t, st, append(slices.Clone(body), 0))
				r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(tt.id.Digests(body)), Op: tt.op + "@1",
					Params: json.RawMessage("{}"), Inputs: []reassemble.InputSpec{reassemble.RefTo(in.ID, in.Size)}}
				if _, err := st.PutRecipe(r); err != nil {
					t.Fatal(err)
				}
			}
			if tt.before == nil {
				tt.before = all
			}
			if tt.after == nil {
				tt.after = all
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			saved := filepath.Join(t.TempDir(), "resume")
			halt := func() {
				if tt.crash {
					if err := os.CopyFS(saved, os.DirFS(filepath.Join(dir, "resume"))); err != nil {
						t.Error(err)
					}
				}
				cancel()
			}
			op.haltAt, op.at = tt.haltAt, halt
			known := &haltReader{r: bytes.NewReader(body), haltAt: tt.haltAt, at: halt}
			knownOf := map[reassemble.Hash]io.ReaderAt{}
			if tt.op == "" {
				knownOf[h] = known
			}
			a := newArchive(t, st, reg)
			if rep, err := a.AliasesOf(ctx, []reassemble.Hash{h}, tt.before, knownOf); tt.haltAt < size && (err != context.Canceled || rep.Failed != 0) {
				t.Fatalf("stopped: %+v, %v; want none failed, %v", rep, err, context.Canceled)
			}
			ref := aliasesOf(t, tt.id, body, tt.after)
			if tt.haltAt == size { // too late to matter
				if as, _ := st.Aliases(h); !sameAliases(as, ref) || len(files(t, dir)) != 0 {
					t.Errorf("aliases %x, want %x; journals %v", as, ref, files(t, dir))
				}
				return
			}
			if fs := files(t, dir); len(fs) != 2 {
				t.Fatalf("journals %v", fs)
			}
			if tt.edit != nil {
				if err := a.EditAliasRecords(h, tt.edit); err != nil {
					t.Fatal(err)
				}
			}
			a.Close()
			st.Close()
			if tt.crash {
				if err := os.RemoveAll(filepath.Join(dir, "resume")); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(saved, filepath.Join(dir, "resume")); err != nil {
					t.Fatal(err)
				}
			}
			if tt.damage != nil {
				tt.damage(t, files(t, dir))
			}

			if st, err = fsstore.Open(dir); err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			op.at, op.starts, known.at, known.first = nil, nil, nil, -1
			var last reassemble.Progress
			a = newArchive(t, st, reg, reassemble.WithProgressMin(1), reassemble.WithObserver(func(e reassemble.Event) {
				if p, ok := e.(reassemble.Progress); ok {
					last = p
				}
			}))
			rep, err := a.AliasesOf(context.Background(), []reassemble.Hash{h}, tt.after, knownOf)
			if err != nil {
				t.Fatal(err)
			}
			if last.Done != size {
				t.Errorf("progress ended at %d of %d", last.Done, size)
			}
			starts, want := op.starts, []int64{tt.want}
			switch {
			case tt.op == "":
				starts = []int64{known.first}
			case tt.want < 0:
				want = []int64{tt.haltAt, 0}
			case tt.op == "whole": // its hashing alone resumed: what is before is built again
				want = []int64{0}
			}
			if !slices.Equal(starts, want) {
				t.Errorf("went on from %v, want %v", starts, want)
			}
			if rep.Added != len(ref) {
				t.Errorf("%+v", rep)
			}
			got, err := st.Aliases(h)
			if err != nil {
				t.Fatal(err)
			}
			if !sameAliases(got, ref) {
				t.Errorf("aliases %x, want %x", got, ref)
			}
			if fs := files(t, dir); len(fs) != 0 {
				t.Errorf("journals left: %v", fs)
			}
		})
	}
}

// haltReader calls at once a read ends at haltAt, and notes where the first read was.
type haltReader struct {
	r      io.ReaderAt
	haltAt int64
	at     func()
	first  int64
}

func (r *haltReader) ReadAt(p []byte, off int64) (int, error) {
	if r.first < 0 {
		r.first = off
	}
	if off >= r.haltAt && r.at != nil {
		r.at()
	}
	if off < r.haltAt {
		p = p[:min(int64(len(p)), r.haltAt-off)]
	}
	return r.r.ReadAt(p, off)
}

// aliasesOf is an uninterrupted run's aliases of body, unjournaled.
func aliasesOf(t *testing.T, id reassemble.HashAlgo, body []byte, kinds []reassemble.DigestKind) []reassemble.Alias {
	t.Helper()
	st := memstore.NewWith(id)
	d := putBlob(t, st, body)
	if _, err := newArchive(t, st, reassemble.NewRegistry()).AliasesOf(context.Background(), []reassemble.Hash{d.ID}, kinds, nil); err != nil {
		t.Fatal(err)
	}
	as, err := st.Aliases(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	return as
}

func sameAliases(x, y []reassemble.Alias) bool {
	for _, s := range [][]reassemble.Alias{x, y} {
		slices.SortFunc(s, func(a, b reassemble.Alias) int { return strings.Compare(string(a.Kind), string(b.Kind)) })
	}
	return slices.EqualFunc(x, y, func(a, b reassemble.Alias) bool { return a.Kind == b.Kind && bytes.Equal(a.Digest, b.Digest) })
}

// TestAliasCheckpointCollected: a collected object's journals go with it, a kept one's stay.
func TestAliasCheckpointCollected(t *testing.T) {
	defer reassemble.SetAliasCheckpoint(1, time.Hour)()
	dir := t.TempDir()
	st, err := fsstore.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	kept, gone := putBlob(t, st, []byte("kept")), putBlob(t, st, []byte("gone"))
	if err := st.SetRef("r", kept.ID); err != nil {
		t.Fatal(err)
	}
	for _, d := range []reassemble.Digests{kept, gone} {
		j, err := st.Journal("alias-1-" + d.ID.String() + "-a")
		if err != nil {
			t.Fatal(err)
		}
		j.Close()
	}
	if _, err := newArchive(t, st, reassemble.NewRegistry()).GC(context.Background(), reassemble.GCOptions{}); err != nil {
		t.Fatal(err)
	}
	fs, _ := filepath.Glob(filepath.Join(dir, "resume", "*"))
	if len(fs) != 1 || !strings.Contains(fs[0], kept.ID.String()) {
		t.Errorf("journals %v", fs)
	}
}

// TestWriteFrom: an object built on from any offset is its bytes there, whatever builds it,
// and an op that is better built whole is not asked for long ranges.
func TestWriteFrom(t *testing.T) {
	const whole = 10_000
	defer reassemble.SetSequentialWhole(whole)()
	st := memstore.New()
	reg := planRegistry(t)
	par := &parallelOp{rangedHaltOp{haltOp{name: "parallel"}}}
	if err := reg.RegisterOp(par); err != nil {
		t.Fatal(err)
	}
	n := uint64(0)
	noise := func(size int) []byte { n++; return planNoise(n, size) }
	blob := func(b []byte) reassemble.InputSpec { d := putBlob(t, st, b); return reassemble.RefTo(d.ID, d.Size) }
	put := func(r *reassemble.Recipe) reassemble.InputSpec {
		if _, err := st.PutRecipe(r); err != nil {
			t.Fatal(err)
		}
		return reassemble.RefTo(r.Target.ID, r.Target.Size)
	}
	b1, b2, b3, b4 := noise(30_000), noise(50_000), noise(40_000), noise(3000)
	cat := put(spliced(t, st, catOp{}.ID(), b1, blob(b1[:100]), blob(b1[100:])))
	parallel := put(spliced(t, st, par.ID(), b2, blob(append(slices.Clone(b2), 1))))
	nested := put(spliced(t, st, splice.ID, slices.Concat(b4, b2, b3), blob(b4), parallel, blob(b3)))
	// cat's pieces are read out of order, and again.
	segs := []splice.Segment{{0, 0, 10_000}, {1, 0, nested.Size()}, {0, 5000, 25_000}, {-1, 0, 7000}, {2, 0, 50_000}, {0, 0, 6000}}
	body := slices.Concat(b1[:10_000], b4, b2, b3, b1[5000:], make([]byte, 7000), b2, b1[:6000])
	params, err := json.Marshal(splice.Params{Segments: segs})
	if err != nil {
		t.Fatal(err)
	}
	top := put(&reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(st.Identity().Digests(body)), Op: splice.ID.String(), Params: params,
		Inputs: []reassemble.InputSpec{cat, nested, parallel}})
	a := newArchive(t, st, reg)
	r := rand.New(rand.NewPCG(1, 2))
	offs := []int64{0, 1, int64(len(body)) - 1, int64(len(body))}
	for range 200 {
		offs = append(offs, r.Int64N(int64(len(body))))
	}
	for _, off := range offs {
		var got bytes.Buffer
		if err := a.WriteFrom(context.Background(), top.Ref.ID, off, &got); err != nil {
			t.Fatalf("from %d: %v", off, err)
		}
		if !bytes.Equal(got.Bytes(), body[off:]) {
			t.Fatalf("from %d: wrong bytes", off)
		}
	}
	for _, s := range par.starts {
		if s > 0 && s <= 50_000-whole {
			t.Errorf("a range of %d bytes asked of an op better built whole", 50_000-s)
		}
	}
}

// TestAliasProgress: a pass counts an object's bytes as they are hashed, not once it ends.
func TestAliasProgress(t *testing.T) {
	const size, haltAt = 8 << 20, 6 << 20
	st := memstore.New()
	op := &haltOp{name: "whole", haltAt: haltAt, at: func() { time.Sleep(350 * time.Millisecond) }}
	reg := reassemble.NewRegistry()
	if err := reg.RegisterOp(op); err != nil {
		t.Fatal(err)
	}
	body := planNoise(1, size)
	in := putBlob(t, st, append(slices.Clone(body), 0))
	r := spliced(t, st, op.ID(), body, reassemble.RefTo(in.ID, in.Size))
	if _, err := st.PutRecipe(r); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var mid []reassemble.Progress
	a := newArchive(t, st, reg, reassemble.WithProgressMin(1), reassemble.WithProgressEvery(100*time.Millisecond), reassemble.WithObserver(func(e reassemble.Event) {
		if p, ok := e.(reassemble.Progress); ok && p.BlobsDone == 0 {
			mu.Lock()
			mid = append(mid, p)
			mu.Unlock()
		}
	}))
	if _, err := a.AliasesOf(context.Background(), []reassemble.Hash{r.Target.ID}, []reassemble.DigestKind{reassemble.KindMD5}, nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.ContainsFunc(mid, func(p reassemble.Progress) bool { return p.Done == haltAt && p.LargestDone == haltAt && p.ETA > 0 }) {
		t.Errorf("midway: %+v", mid)
	}
}
