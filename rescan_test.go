package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// catOp concatenates its inputs: enough to build a target an analyzer split into pieces.
type catOp struct{}

func (catOp) ID() reassemble.OpID        { return reassemble.OpID{Name: "cat", Version: 1} }
func (catOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1 << 20} }
func (catOp) Check(_ json.RawMessage, inputs []int64, size int64) error {
	var sum int64
	for _, n := range inputs {
		sum += n
	}
	if sum != size {
		return fmt.Errorf("cat: inputs sum to %d, want %d", sum, size)
	}
	return nil
}
func (catOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, _ int64, w io.Writer) error {
	for _, in := range inputs {
		rc, err := in.Open()
		if err != nil {
			return err
		}
		_, err = io.Copy(w, rc)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// kindAna takes nothing, and has a fingerprint for one kind.
type kindAna struct{ fp string }

func (kindAna) ID() reassemble.OpID                       { return reassemble.OpID{Name: "kind", Version: 1} }
func (kindAna) Sniff([]byte, int64, reassemble.Hint) bool { return false }
func (kindAna) Analyze(context.Context, reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) {
	return nil, nil
}
func (kindAna) FingerprintedKinds() []string { return []string{"k"} }
func (a kindAna) KindFingerprint(kind string) string {
	if kind != "k" {
		return ""
	}
	return a.fp
}

// pkgAna decomposes a "PKG"-headed object into its header plus the body split into parts: at
// version 2 it splits the body finer than version 1 did, so a rescan with it improves what
// version 1 stored.
type pkgAna struct{ version, parts int }

func (p pkgAna) ID() reassemble.OpID { return reassemble.OpID{Name: "pkg", Version: p.version} }
func (pkgAna) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("PKG"))
}
func (p pkgAna) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	buf := make([]byte, obj.Size())
	if _, err := obj.ReadAt(buf, 0); err != nil && err != io.EOF {
		return nil, err
	}
	hdr, body := buf[:3], buf[3:]
	hin, err := emit.Data(hdr)
	if err != nil {
		return nil, err
	}
	inputs := []reassemble.InputSpec{hin}
	n := len(body) / p.parts
	for i := 0; i < p.parts; i++ {
		piece := body[i*n:]
		if i < p.parts-1 {
			piece = body[i*n : (i+1)*n]
		}
		cin, err := emit.Child(bytes.NewReader(piece), reassemble.Hint{Path: fmt.Sprintf("part%d", i)})
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, cin)
	}
	return &reassemble.Proposal{Op: catOp{}.ID(), Params: struct{}{}, Inputs: inputs}, nil
}

func sha256of(b []byte) reassemble.Hash {
	dg := reassemble.NewDigester(reassemble.DefaultHash)
	dg.Write(b)
	return dg.Sum().ID
}

// TestRescanNewerVersion decomposes an object with pkg@1, then registers pkg@2 and rescans:
// the newer version re-analyzes what it already decomposed and splits the body finer, adding
// its recipe beside the old. A second rescan finds nothing left to do.
func TestRescanNewerVersion(t *testing.T) {
	obj := []byte("PKGxxxxyyyy")
	ctx := context.Background()
	st := memstore.New()

	reg := reassemble.NewRegistry()
	if err := reg.RegisterOp(catOp{}); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterAnalyzer(pkgAna{version: 1, parts: 1}, 10); err != nil {
		t.Fatal(err)
	}
	a := newArchive(t, st, reg, reassemble.WithLog(t.Logf))
	d, err := a.Ingest(ctx, bytes.NewReader(obj), reassemble.Hint{Path: "pkg.bin"})
	if err != nil {
		t.Fatal(err)
	}
	// pkg@1 kept the body whole; the finer pieces do not exist yet.
	if ok, _ := a.Exists(sha256of([]byte("xxxxyyyy"))); !ok {
		t.Fatal("pkg@1 did not store the whole body")
	}
	if ok, _ := a.Exists(sha256of([]byte("xxxx"))); ok {
		t.Fatal("a finer piece exists before pkg@2 ran")
	}

	reg2 := reg.Clone()
	if err := reg2.RegisterAnalyzer(pkgAna{version: 2, parts: 2}, 11); err != nil {
		t.Fatal(err)
	}
	a2 := newArchive(t, st, reg2, reassemble.WithLog(t.Logf))

	rep, err := a2.Rescan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Revised != 1 {
		t.Errorf("revised %d, want 1", rep.Revised)
	}
	for _, piece := range []string{"xxxx", "yyyy"} {
		if ok, _ := a2.Exists(sha256of([]byte(piece))); !ok {
			t.Errorf("pkg@2 did not store the %q piece", piece)
		}
	}
	// The object has both recipes now and still builds byte for byte.
	if rs, err := st.Recipes(d.ID); err != nil || len(rs) != 2 {
		t.Fatalf("recipes %d, want 2 (%v)", len(rs), err)
	}
	var got bytes.Buffer
	if err := a2.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), obj) {
		t.Fatalf("rebuild differs (%v)", err)
	}

	// Nothing newer is registered, so a second rescan revises nothing.
	rep2, err := a2.Rescan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Revised != 0 {
		t.Errorf("second rescan revised %d, want 0", rep2.Revised)
	}
}

// noteAna only observes: it notes a "KEY"-named object's bytes and proposes nothing.
type noteAna struct{}

func (noteAna) ID() reassemble.OpID { return reassemble.OpID{Name: "note", Version: 1} }
func (noteAna) Sniff(_ []byte, _ int64, hint reassemble.Hint) bool {
	return hint.Path == "KEY"
}
func (noteAna) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	buf := make([]byte, obj.Size())
	if _, err := obj.ReadAt(buf, 0); err != nil && err != io.EOF {
		return nil, err
	}
	return nil, emit.Remember("test.key", string(buf))
}

// TestObservingAnalyzer: an analyzer that returns no proposal and no error has observed the
// object. Nothing is rejected, the analyzers after it still try, and it counts as tried.
func TestObservingAnalyzer(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	reg := reassemble.NewRegistry()
	if err := errors.Join(reg.RegisterOp(catOp{}), reg.RegisterAnalyzer(noteAna{}, 20), reg.RegisterAnalyzer(pkgAna{version: 1, parts: 2}, 10)); err != nil {
		t.Fatal(err)
	}
	var rejected []reassemble.Rejected
	a := newArchive(t, st, reg, reassemble.WithLog(t.Logf), reassemble.WithObserver(func(e reassemble.Event) {
		if r, ok := e.(reassemble.Rejected); ok {
			rejected = append(rejected, r)
		}
	}))
	for _, tt := range []struct {
		obj     string
		decomps bool // pkg@1 decomposed it after note@1
	}{
		{"PKGxxxxyyyy", true},
		{"secret", false},
	} {
		d, err := a.Ingest(ctx, bytes.NewReader([]byte(tt.obj)), reassemble.Hint{Path: "KEY"})
		if err != nil {
			t.Fatal(err)
		}
		rs, _ := st.Recipes(d.ID)
		tried, _ := st.Tried(d.ID, "")
		if (len(rs) > 0) != tt.decomps || !tt.decomps && !slices.Contains(tried, "note@1") {
			t.Errorf("%q: %d recipes, tried %v", tt.obj, len(rs), tried)
		}
	}
	if notes, err := st.Note("test.key"); err != nil || !slices.Equal(notes, []string{"PKGxxxxyyyy", "secret"}) {
		t.Errorf("notes %v, %v", notes, err)
	}
	if len(rejected) > 0 {
		t.Errorf("rejected: %+v", rejected)
	}
}

// errAna fails on every object with the error its contents name.
type errAna map[string]error

func (errAna) ID() reassemble.OpID { return reassemble.OpID{Name: "err", Version: 1} }
func (errAna) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("ERR"))
}
func (e errAna) Analyze(_ context.Context, obj reassemble.Object, _ reassemble.Emitter) (*reassemble.Proposal, error) {
	buf := make([]byte, obj.Size())
	if _, err := obj.ReadAt(buf, 0); err != nil && err != io.EOF {
		return nil, err
	}
	return nil, e[string(buf)]
}

// TestTriedOnVerdicts: an analyzer that fails on an object has tried it only if the failure is
// its verdict, not the work cut short or the store failing it.
func TestTriedOnVerdicts(t *testing.T) {
	ana := errAna{
		"ERR declined":  errors.New("not this format"),
		"ERR closed":    fmt.Errorf("blockmap@1: input 1842: %w", os.ErrClosed),
		"ERR read":      &fs.PathError{Op: "read", Path: "blob", Err: syscall.EIO},
		"ERR missing":   fmt.Errorf("input: %w", reassemble.ErrNotFound),
		"ERR cancelled": context.Canceled,
	}
	reg := reassemble.NewRegistry()
	if err := reg.RegisterAnalyzer(ana, 10); err != nil {
		t.Fatal(err)
	}
	st := memstore.New()
	a := newArchive(t, st, reg)
	for obj, want := range map[string]bool{
		"ERR declined": true, "ERR closed": false, "ERR read": false, "ERR missing": false, "ERR cancelled": false,
	} {
		d, err := a.Ingest(context.Background(), bytes.NewReader([]byte(obj)), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		if tried, _ := st.Tried(d.ID, ""); slices.Contains(tried, "err@1") != want {
			t.Errorf("%q: tried %v, want err@1 there: %v", obj, tried, want)
		}
	}
}

// halfAna reports its analysis half done, then waits for release before proposing nothing.
type halfAna struct{ started, release chan struct{} }

func (halfAna) ID() reassemble.OpID { return reassemble.OpID{Name: "half", Version: 1} }
func (halfAna) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("HALF"))
}
func (h halfAna) Analyze(ctx context.Context, obj reassemble.Object, _ reassemble.Emitter) (*reassemble.Proposal, error) {
	reassemble.Report(ctx, obj.Size()/2, obj.Size())
	close(h.started)
	<-h.release
	return nil, nil
}

// A whole-store rescan credits a blob in flight with how far the analysis under it has got,
// not only once it ends.
func TestRescanCreditsInFlight(t *testing.T) {
	obj := bytes.Repeat([]byte("HALF"), 25)
	ctx := context.Background()
	st := memstore.New()
	if _, err := newArchive(t, st, reassemble.NewRegistry()).Ingest(ctx, bytes.NewReader(obj), reassemble.Hint{Path: "half.bin"}); err != nil {
		t.Fatal(err)
	}
	reg := reassemble.NewRegistry()
	ana := halfAna{make(chan struct{}), make(chan struct{})}
	if err := reg.RegisterAnalyzer(ana, 10); err != nil {
		t.Fatal(err)
	}
	credited := make(chan int64, 1)
	a := newArchive(t, st, reg, reassemble.WithProgressEvery(100*time.Millisecond), reassemble.WithObserver(func(e reassemble.Event) {
		if p, ok := e.(reassemble.Progress); ok && p.Op == "rescanning" && p.BlobsDone == 0 && p.Done > 0 {
			select {
			case credited <- p.Done:
			default:
			}
		}
	}))
	done := make(chan error, 1)
	go func() {
		_, err := a.Rescan(ctx)
		done <- err
	}()
	<-ana.started
	select {
	case n := <-credited:
		if n != int64(len(obj))/2 {
			t.Errorf("credited %d bytes in flight, want %d", n, len(obj)/2)
		}
	case <-time.After(5 * time.Second):
		t.Error("nothing credited while the blob was in flight")
	}
	close(ana.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// planCounter counts the recipe walks Rescan plans with, passing on what it plans from.
type planCounter struct {
	reassemble.Store
	walks int
}

func (c *planCounter) AllRecipes(fn func(*reassemble.Recipe) error) error {
	c.walks++
	return c.Store.AllRecipes(fn)
}

func (c *planCounter) RecipeSummaries(ctx context.Context, total func(int64), fn func(*reassemble.RecipeSummary) error) error {
	c.walks++
	return c.Store.(reassemble.RecipeSummarizer).RecipeSummaries(ctx, total, fn)
}

func (c *planCounter) Generation() (reassemble.Generation, error) {
	return c.Store.(reassemble.Generationer).Generation()
}

func (c *planCounter) News() (reassemble.News, error) {
	return c.Store.(reassemble.NewsCounter).News()
}

func (c *planCounter) AllTried(ctx context.Context, total func(int64), fn func(reassemble.Hash, string, []string) error) error {
	if ta, ok := c.Store.(reassemble.TriedAller); ok {
		return ta.AllTried(ctx, total, fn)
	}
	return errors.New("not a TriedAller")
}

// TestRescanSettled checks a rescan that found nothing to do is not planned again until the
// store's blobs or recipes, or the analyzers, change, and that each pass, planned or not,
// leaves the store as a planned one would.
func TestRescanSettled(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"memstore", "fsstore"} {
		t.Run(kind, func(t *testing.T) {
			var st reassemble.Store = memstore.New()
			if kind == "fsstore" {
				fst, err := fsstore.Init(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { fst.Close() })
				st = fst
			}
			pc := &planCounter{Store: st}
			var plain reassemble.Store = pc
			if kind == "memstore" { // no summaries: planned from AllRecipes
				plain = struct {
					reassemble.Store
					reassemble.Generationer
					reassemble.NewsCounter
				}{pc, pc, pc}
			}
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(catOp{}); err != nil {
				t.Fatal(err)
			}
			if err := reg.RegisterAnalyzer(pkgAna{version: 1, parts: 1}, 10); err != nil {
				t.Fatal(err)
			}
			var freed atomic.Int64
			a := newArchive(t, plain, reg, reassemble.WithObserver(func(e reassemble.Event) {
				if e, ok := e.(reassemble.Freed); ok {
					freed.Add(e.Size)
				}
			}))
			if _, err := a.Ingest(ctx, bytes.NewReader([]byte("PKGxxxxyyyy")), reassemble.Hint{Path: "pkg.bin"}); err != nil {
				t.Fatal(err)
			}
			steps := []struct {
				name    string
				change  func(t *testing.T)
				owed    bool // before it
				untried bool // too
				planned bool
				revised int
				trashed int64
			}{
				{"first", func(*testing.T) {}, true, true, true, 0, 0},
				{"nothing changed", func(*testing.T) {}, false, false, false, 0, 0},
				{"a pin and a note", func(t *testing.T) {
					if err := st.Pin("x", []reassemble.Hash{sha256of([]byte("xxxx"))}, time.Now().Add(time.Hour)); err != nil {
						t.Fatal(err)
					}
					if err := st.AddNote("ns", []string{"v"}); err != nil {
						t.Fatal(err)
					}
				}, false, false, false, 0, 0},
				{"a blob added", func(t *testing.T) { putBlob(t, st, []byte("opaque")) }, false, true, true, 0, 0},
				{"after a pass that tried it", func(*testing.T) {}, false, false, false, 0, 0},
				{"a ref", func(t *testing.T) {
					if err := st.SetRef("r", sha256of([]byte("opaque"))); err != nil {
						t.Fatal(err)
					}
				}, false, true, true, 0, 0},
				{"the same ref", func(t *testing.T) {
					if err := st.SetRef("r", sha256of([]byte("opaque"))); err != nil {
						t.Fatal(err)
					}
				}, false, false, false, 0, 0},
				{"a newer analyzer", func(t *testing.T) {
					if err := reg.RegisterAnalyzer(pkgAna{version: 2, parts: 2}, 11); err != nil {
						t.Fatal(err)
					}
				}, true, true, true, 1, 0},
				{"a blob it decomposes", func(t *testing.T) { putBlob(t, st, []byte("PKGaaaabbbb")) }, false, true, true, 0, 11},
				{"a kind's fingerprint", func(t *testing.T) {
					if err := reg.RegisterAnalyzer(kindAna{"1"}, 12); err != nil {
						t.Fatal(err)
					}
				}, true, true, true, 0, 0},
				{"another", func(t *testing.T) {
					if err := reg.ReplaceAnalyzer(kindAna{"2"}); err != nil {
						t.Fatal(err)
					}
				}, true, true, false, 0, 0},
				{"settled after it", func(*testing.T) {}, false, false, false, 0, 0},
				{"one of a kind nothing has", func(t *testing.T) {
					if err := reg.ReplaceAnalyzer(kindAna{"3"}); err != nil {
						t.Fatal(err)
					}
				}, true, true, false, 0, 0},
			}
			for _, s := range steps {
				s.change(t)
				if owed, err := a.RescanOwed(); err != nil || owed != s.owed {
					t.Errorf("%s: owed %v, want %v: %v", s.name, owed, s.owed, err)
				}
				if untried, err := a.Untried(); err != nil || untried != s.untried {
					t.Errorf("%s: untried %v, want %v: %v", s.name, untried, s.untried, err)
				}
				before := pc.walks
				rep, err := a.Rescan(ctx)
				if err != nil {
					t.Fatalf("%s: %v", s.name, err)
				}
				if owed, err := a.RescanOwed(); err != nil || owed {
					t.Errorf("%s: still owed: %v", s.name, err)
				}
				if planned := pc.walks > before; planned != s.planned {
					t.Errorf("%s: planned %v, want %v", s.name, planned, s.planned)
				}
				if rep.Revised != s.revised {
					t.Errorf("%s: revised %d, want %d", s.name, rep.Revised, s.revised)
				}
				if n := freed.Swap(0); n != s.trashed || rep.Trashed != s.trashed {
					t.Errorf("%s: %d bytes sent as freed, %d reported, want %d", s.name, n, rep.Trashed, s.trashed)
				}
			}
		})
	}
}

// TestRescanReadsAsBuilt checks an analyzer revising a decomposed object reads past its head
// as the object is built, not once all of it is.
func TestRescanReadsAsBuilt(t *testing.T) {
	const size, before = 4 << 20, 1 << 20 // built up to before, then held until read
	content := fill(5, size)
	ctx := context.Background()
	st := memstore.New()
	op := &heldOp{content: content, at: before, gate: make(chan struct{})}
	dg := reassemble.NewDigester(reassemble.DefaultHash)
	dg.Write(content)
	r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(dg.Sum()), Op: op.ID().String(),
		Params: json.RawMessage("{}"), Inputs: []reassemble.InputSpec{},
		Meta: &reassemble.Meta{Analyzer: "probe@1"}} // decomposed by an older version
	if _, err := st.PutRecipe(r); err != nil {
		t.Fatal(err)
	}
	h := r.Target.ID
	reg := reassemble.NewRegistry()
	if err := reg.RegisterOp(op); err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	if err := reg.RegisterAnalyzer(probeAna{off: before - 100, read: read}, 10); err != nil {
		t.Fatal(err)
	}
	var planned atomic.Int64 // plan tasks of the object's
	a := newArchive(t, st, reg, reassemble.WithObserver(func(e reassemble.Event) {
		if te, ok := e.(reassemble.TaskStarted); ok && te.Status.Kind == "plan" && te.Status.Name == h.String() {
			planned.Add(1)
		}
	}))
	close(op.gate)
	if _, err := a.Verify(ctx, h, false); err != nil { // records its range table, for the head's read
		t.Fatal(err)
	}
	op.gate = make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := a.Rescan(ctx)
		done <- err
	}()
	select {
	case err := <-read:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the analyzer's read past the head waited for the whole object")
	}
	close(op.gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if planned.Load() == 0 {
		t.Error("its plan was no task")
	}
}

// planOrder notes in log what planning reads after the recipes.
type planOrder struct {
	planCounter
	log *[]string
}

func (o *planOrder) Refs() (map[string]reassemble.Hash, error) {
	*o.log = append(*o.log, "refs")
	return o.Store.Refs()
}

func (o *planOrder) Blobs(fn func(reassemble.Hash, int64) error) error {
	*o.log = append(*o.log, "blobs")
	return o.Store.Blobs(fn)
}

func (o *planOrder) AllTried(ctx context.Context, total func(int64), fn func(reassemble.Hash, string, []string) error) error {
	*o.log = append(*o.log, "tried keys")
	return o.planCounter.AllTried(ctx, total, fn)
}

// TestRescanPlanTasks checks what each task of a plan covers, and that the tried keys are read
// after the blobs: read before, an object forgotten and ingested again between the two would be
// taken for tried.
func TestRescanPlanTasks(t *testing.T) {
	st, err := fsstore.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	reg := reassemble.NewRegistry()
	if err := reg.RegisterOp(catOp{}); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		d := putBlob(t, st, fill(byte(i), 1000))
		for _, kind := range []string{"", "k"} {
			if err := st.AddTried(d.ID, kind, []string{"x@1"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	var log []string
	a := newArchive(t, &planOrder{planCounter{Store: st}, &log}, reg, reassemble.WithObserver(func(e reassemble.Event) {
		switch e := e.(type) {
		case reassemble.TaskStarted:
			if e.Status.Kind == "plan" {
				log = append(log, e.Status.Name+" starts")
			}
		case reassemble.TaskEnded:
			if e.Status.Kind == "plan" {
				log = append(log, fmt.Sprintf("%s ends, %d of %d %s", e.Status.Name, e.Status.Done, e.Status.Total, e.Status.Unit))
			}
		}
	}))
	log = nil
	if _, err := a.Rescan(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{"recipes starts", "recipes ends, 0 of 0 recipes", "tried starts", "refs", "blobs", "tried keys", "tried ends, 6 of 6 rows", "objects starts", "objects ends, 3 of 3 objects"}
	if got := log[:min(len(log), len(want))]; !slices.Equal(got, want) {
		t.Errorf("planned as\n%q, want\n%q", got, want)
	}
}

// heldOp builds content, holding at byte at until gate is closed.
type heldOp struct {
	content []byte
	at      int
	gate    chan struct{}
}

func (*heldOp) ID() reassemble.OpID                         { return reassemble.OpID{Name: "held", Version: 1} }
func (*heldOp) Estimate() reassemble.Speed                  { return reassemble.Speed{Throughput: 1e9} }
func (*heldOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (o *heldOp) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, _ int64, w io.Writer) error {
	if _, err := w.Write(o.content[:o.at]); err != nil {
		return err
	}
	select {
	case <-o.gate:
	case <-ctx.Done():
		return ctx.Err()
	}
	_, err := w.Write(o.content[o.at:])
	return err
}

// probeAna@2 reads a byte at off and reports the read, proposing nothing.
type probeAna struct {
	off  int64
	read chan error
}

func (probeAna) ID() reassemble.OpID                       { return reassemble.OpID{Name: "probe", Version: 2} }
func (probeAna) Sniff([]byte, int64, reassemble.Hint) bool { return true }
func (p probeAna) Analyze(_ context.Context, obj reassemble.Object, _ reassemble.Emitter) (*reassemble.Proposal, error) {
	_, err := obj.ReadAt(make([]byte, 1), p.off)
	select {
	case p.read <- err:
	default:
	}
	return nil, nil
}

// TestRescanReadFailureNotTried checks an analyzer revising an object has tried it only if
// its reads of the object succeeded: an error it returns after one failed, whatever it says,
// is no verdict.
func TestRescanReadFailureNotTried(t *testing.T) {
	for _, tt := range []struct {
		name      string
		fail      bool
		wantTried bool
	}{
		{"its read failed", true, false},
		{"its read succeeded", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const size = 1 << 20
			content := fill(7, size)
			ctx := context.Background()
			st := memstore.New()
			dg := reassemble.NewDigester(reassemble.DefaultHash)
			dg.Write(content)
			op := &failOp{content: content}
			r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(dg.Sum()), Op: op.ID().String(),
				Params: json.RawMessage("{}"), Inputs: []reassemble.InputSpec{}, Meta: &reassemble.Meta{Analyzer: "opaque@1"}}
			if _, err := st.PutRecipe(r); err != nil {
				t.Fatal(err)
			}
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(op); err != nil {
				t.Fatal(err)
			}
			if err := reg.RegisterAnalyzer(opaqueAna{}, 10); err != nil {
				t.Fatal(err)
			}
			var rejected []reassemble.Rejected
			a := newArchive(t, st, reg, reassemble.WithBuildCache(0), reassemble.WithObserver(func(e reassemble.Event) {
				if r, ok := e.(reassemble.Rejected); ok {
					rejected = append(rejected, r)
				}
			}))
			if _, err := a.Verify(ctx, r.Target.ID, false); err != nil { // its range table
				t.Fatal(err)
			}
			op.fail.Store(tt.fail)
			if _, err := a.Rescan(ctx); err != nil {
				t.Fatal(err)
			}
			tried, _ := st.Tried(r.Target.ID, "")
			if got := slices.Contains(tried, "opaque@2"); got != tt.wantTried {
				t.Errorf("tried %v, want opaque@2 there: %v", tried, tt.wantTried)
			}
			if len(rejected) != 1 || rejected[0].Retry == tt.wantTried {
				t.Errorf("rejected %+v, want one, to be retried: %v", rejected, !tt.wantTried)
			}
		})
	}
}

// failOp builds content, failing past its first half when fail is set.
type failOp struct {
	content []byte
	fail    atomic.Bool
}

func (*failOp) ID() reassemble.OpID                         { return reassemble.OpID{Name: "failing", Version: 1} }
func (*failOp) Estimate() reassemble.Speed                  { return reassemble.Speed{Throughput: 1e9} }
func (*failOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (o *failOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, _ int64, w io.Writer) error {
	half := len(o.content) / 2
	if _, err := w.Write(o.content[:half]); err != nil {
		return err
	}
	if o.fail.Load() {
		return errors.New("input 177 [0, +194): file already closed") // its cause lost
	}
	_, err := w.Write(o.content[half:])
	return err
}

// opaqueAna@2 reads its object's last byte, and declines it in words that keep no cause.
type opaqueAna struct{}

func (opaqueAna) ID() reassemble.OpID                       { return reassemble.OpID{Name: "opaque", Version: 2} }
func (opaqueAna) Sniff([]byte, int64, reassemble.Hint) bool { return true }
func (opaqueAna) Analyze(_ context.Context, obj reassemble.Object, _ reassemble.Emitter) (*reassemble.Proposal, error) {
	_, err := obj.ReadAt(make([]byte, 1), obj.Size()-1)
	return nil, fmt.Errorf("no superblock: %v", err)
}

// watchedAna is pkgAna, on called with the size of each object as its analysis begins, and
// what that returns as it ends.
type watchedAna struct {
	pkgAna
	on func(ctx context.Context, size int64, emit reassemble.Emitter) (end func())
}

func (w watchedAna) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	defer w.on(ctx, obj.Size(), emit)()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return w.pkgAna.Analyze(ctx, obj, emit)
}

func watched(on func(ctx context.Context, size int64, emit reassemble.Emitter) func()) *reassemble.Registry {
	reg := reassemble.NewRegistry()
	reg.RegisterOp(catOp{})
	reg.RegisterAnalyzer(watchedAna{pkgAna{1, 2}, on}, 1)
	return reg
}

// ingestSized stores n objects whole for watchedAna, the i'th of 1000-i bytes.
func ingestSized(t *testing.T, st reassemble.Store, n int) (hs []reassemble.Hash) {
	t.Helper()
	a := reassemble.New(st, reassemble.NewRegistry())
	defer a.Close()
	for i := range n {
		b := append([]byte("PKG"), bytes.Repeat([]byte{byte(i)}, 997-i)...)
		d, err := a.Ingest(context.Background(), bytes.NewReader(b), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		hs = append(hs, d.ID)
	}
	return hs
}

// TestRescanBesideSlow: one object that writes, and then lasts until all others are done,
// holds none of them up, and they start in order, never more at once than asked for.
func TestRescanBesideSlow(t *testing.T) {
	defer reassemble.SetCheckpointEvery(time.Hour)() // no commit but for one that waits
	for _, tt := range []struct {
		store string
		jobs  int
	}{{"memstore", 2}, {"memstore", 8}, {"fsstore", 2}, {"fsstore", 8}} {
		t.Run(fmt.Sprintf("%s, %d at once", tt.store, tt.jobs), func(t *testing.T) {
			var st reassemble.Store = memstore.New()
			if tt.store == "fsstore" {
				fs, err := fsstore.Init(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer fs.Close()
				st = fs
			}
			n := 3*tt.jobs + 2
			ingestSized(t, st, n)
			var mu sync.Mutex
			started, running := 0, 0
			var others sync.WaitGroup
			others.Add(n - 1)
			a := reassemble.New(st, watched(func(_ context.Context, size int64, emit reassemble.Emitter) func() {
				i := int(1000 - size)
				mu.Lock()
				if i >= started+tt.jobs {
					t.Errorf("object %d started after only %d", i, started)
				}
				started++
				if running++; running > tt.jobs {
					t.Errorf("%d at once", running)
				}
				mu.Unlock()
				if i == 0 {
					if _, err := emit.Child(bytes.NewReader([]byte("written first")), reassemble.Hint{}); err != nil {
						t.Error(err)
					}
					done := make(chan struct{})
					go func() { others.Wait(); close(done) }()
					select {
					case <-done:
					case <-time.After(10 * time.Second):
						t.Error("the others wait for the slow one")
					}
				}
				return func() {
					mu.Lock()
					running--
					mu.Unlock()
					if i > 0 {
						others.Done()
					}
				}
			}), reassemble.WithConcurrency(tt.jobs))
			defer a.Close()
			if rep, err := a.Rescan(context.Background()); err != nil || rep.Decomposed != n {
				t.Errorf("%+v, %v; want %d decomposed", rep, err, n)
			}
		})
	}
}

// failsOn calls on before each lookup of h's recipes, in a batch or not, and fails it with
// what that returns.
type failsOn struct {
	*fsstore.Store
	h  reassemble.Hash
	on func() error
}

func (s failsOn) BatchScope(fn func(reassemble.Store) error) error {
	return s.Store.BatchScope(func(v reassemble.Store) error { return fn(failsOn{v.(*fsstore.Store), s.h, s.on}) })
}

func (s failsOn) Recipes(h reassemble.Hash) ([]*reassemble.Recipe, error) {
	if h == s.h {
		if err := s.on(); err != nil {
			return nil, err
		}
	}
	return s.Store.Recipes(h)
}

// TestRescanStopped stops a rescan at its last object, the first still running and the rest
// committed: those stay decomposed, and the next rescan leaves them alone.
func TestRescanStopped(t *testing.T) {
	defer reassemble.SetCheckpointEvery(10 * time.Millisecond)()
	const n = 8
	broken := errors.New("broken")
	for _, tt := range []struct {
		name string
		fail error // of the last object; else the rescan is cancelled
		want error
		left []int64 // sizes of the objects the next rescan opens
	}{
		{"cancelled", nil, context.Canceled, []int64{1000, 993}},
		{"the last fails", broken, broken, []int64{993}}, // the first ends, and is kept
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			st, err := fsstore.Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			hs := ingestSized(t, st, n)
			beside, err := fsstore.Open(dir) // sees what is committed
			if err != nil {
				t.Fatal(err)
			}
			defer beside.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var armed atomic.Bool
			stopped := make(chan struct{})
			on := func() error {
				if !armed.CompareAndSwap(true, false) {
					return nil
				}
				defer close(stopped)
				for _, h := range hs[1 : n-1] {
					for at := time.Now(); ; time.Sleep(time.Millisecond) {
						if rs, err := beside.Recipes(h); err != nil || len(rs) > 0 {
							break
						} else if time.Since(at) > 10*time.Second {
							t.Errorf("%s is not committed", h)
							break
						}
					}
				}
				if tt.fail == nil {
					cancel()
				}
				return tt.fail
			}
			a := reassemble.New(failsOn{st, hs[n-1], on}, watched(func(_ context.Context, size int64, _ reassemble.Emitter) func() {
				if size == 1000 {
					armed.Store(true)
					select {
					case <-stopped:
					case <-time.After(20 * time.Second):
						t.Error("the last did not start")
					}
				}
				return func() {}
			}), reassemble.WithConcurrency(2))
			if _, err := a.Rescan(ctx); !errors.Is(err, tt.want) {
				t.Errorf("%v, want %v", err, tt.want)
			}
			a.Close()
			st.Close()

			if st, err = fsstore.Open(dir); err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			var got []int64
			b := reassemble.New(st, watched(func(_ context.Context, size int64, _ reassemble.Emitter) func() {
				got = append(got, size)
				return func() {}
			}), reassemble.WithConcurrency(1))
			defer b.Close()
			if _, err := b.Rescan(context.Background()); err != nil || !slices.Equal(got, tt.left) {
				t.Errorf("the next opened %d, %v; want %d", got, err, tt.left)
			}
		})
	}
}
