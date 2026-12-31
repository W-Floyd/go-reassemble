package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/anchors"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// gateAna splits a "GATE"-headed object into its header and two halves, storing the first
// half and calling stored before it goes on to the second: a hook for work on the store while
// the ingest is part-way through.
type gateAna struct{ stored func() }

func (gateAna) ID() reassemble.OpID { return reassemble.OpID{Name: "gate", Version: 1} }
func (gateAna) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("GATE"))
}
func (g gateAna) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	buf := make([]byte, obj.Size())
	if _, err := obj.ReadAt(buf, 0); err != nil && err != io.EOF {
		return nil, err
	}
	body := buf[4:]
	hin, err := emit.Data(buf[:4])
	if err != nil {
		return nil, err
	}
	first, err := emit.Child(bytes.NewReader(body[:len(body)/2]), reassemble.Hint{Path: "first"})
	if err != nil {
		return nil, err
	}
	g.stored()
	second, err := emit.Child(bytes.NewReader(body[len(body)/2:]), reassemble.Hint{Path: "second"})
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{Op: catOp{}.ID(), Params: struct{}{}, Inputs: []reassemble.InputSpec{hin, first, second}}, nil
}

func noise(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, seed))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// TestGCBesideIngestAndReads runs GC from a second archive while an ingest is part-way
// through, after an ingest has returned but before its ref is set, and while a reader has an
// object open: none of them may lose what it is using. The second archive shares the store
// (one process) or opens the same directory again (another process, as far as the store
// can tell).
func TestGCBesideIngestAndReads(t *testing.T) {
	stores := []struct {
		name string
		open func(t *testing.T) (ingester, collector reassemble.Store)
	}{
		{"memstore", func(*testing.T) (reassemble.Store, reassemble.Store) {
			st := memstore.New()
			return st, st
		}},
		{"fsstore, two handles", func(t *testing.T) (reassemble.Store, reassemble.Store) {
			dir := t.TempDir()
			a, err := fsstore.Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			b, err := fsstore.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { a.Close(); b.Close() })
			return a, b
		}},
	}
	ctx := context.Background()
	for _, sto := range stores {
		reg := func(g gateAna) *reassemble.Registry {
			r := reassemble.NewRegistry()
			if err := r.RegisterOp(catOp{}); err != nil {
				t.Fatal(err)
			}
			if err := r.RegisterAnalyzer(g, 10); err != nil {
				t.Fatal(err)
			}
			return r
		}
		collect := func(t *testing.T, st reassemble.Store) {
			t.Helper()
			if _, err := newArchive(t, st, reg(gateAna{}), reassemble.WithLog(t.Logf)).GC(ctx, reassemble.GCOptions{}); err != nil {
				t.Errorf("gc: %v", err)
			}
		}
		builds := func(t *testing.T, a *reassemble.Archive, h reassemble.Hash, want []byte) {
			t.Helper()
			var got bytes.Buffer
			if err := a.Build(ctx, h, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
				t.Errorf("build: %d bytes, %v", got.Len(), err)
			}
		}

		t.Run(sto.name+"/ingest, part-way", func(t *testing.T) {
			st, other := sto.open(t)
			obj := append([]byte("GATE"), noise(1, 64<<10)...)
			var a *reassemble.Archive
			a = newArchive(t, st, reg(gateAna{stored: func() {
				// What the ingest has stored so far is committed, as a short batch would.
				if c, ok := st.(reassemble.Checkpointer); ok {
					if err := c.Checkpoint(); err != nil {
						t.Error(err)
					}
				}
				collect(t, other)
			}}), reassemble.WithLog(t.Logf))
			d, err := a.Ingest(ctx, bytes.NewReader(obj), reassemble.Hint{Path: "gate.bin"})
			if err != nil {
				t.Fatalf("ingest: %v", err)
			}
			if err := st.SetRef("gate", d.ID); err != nil {
				t.Fatal(err)
			}
			builds(t, a, d.ID, obj)
		})

		// Another writer gets in while an ingest is part-way through its batch, without
		// waiting for it to end, and a read beside both succeeds.
		t.Run(sto.name+"/ingest beside an ingest", func(t *testing.T) {
			st, other := sto.open(t)
			first := noise(7, 32<<10)
			b := newArchive(t, other, reg(gateAna{}), reassemble.WithLog(t.Logf))
			d0, err := b.Ingest(ctx, bytes.NewReader(first), reassemble.Hint{})
			if err != nil {
				t.Fatal(err)
			}
			obj := append([]byte("GATE"), noise(8, 64<<10)...)
			second := noise(9, 32<<10)
			var took time.Duration
			a := newArchive(t, st, reg(gateAna{stored: func() {
				start := time.Now()
				d, err := b.Ingest(ctx, bytes.NewReader(second), reassemble.Hint{})
				if err == nil {
					err = other.SetRef("second", d.ID)
				}
				if err != nil {
					t.Errorf("ingest beside an ingest: %v", err)
				}
				took = time.Since(start)
				builds(t, b, d0.ID, first)
			}}), reassemble.WithLog(t.Logf))
			d, err := a.Ingest(ctx, bytes.NewReader(obj), reassemble.Hint{Path: "gate.bin"})
			if err != nil {
				t.Fatalf("ingest: %v", err)
			}
			builds(t, a, d.ID, obj)
			if took > 5*time.Second {
				t.Errorf("the second ingest waited %v for the first", took)
			}
		})

		t.Run(sto.name+"/ingest, before its ref", func(t *testing.T) {
			st, other := sto.open(t)
			obj := noise(2, 32<<10)
			a := newArchive(t, st, reg(gateAna{}), reassemble.WithLog(t.Logf))
			// Stored once, unreferenced, then ingested again: found, so nothing is written.
			for range 2 {
				if _, err := a.Ingest(ctx, bytes.NewReader(obj), reassemble.Hint{Path: "plain.bin"}); err != nil {
					t.Fatal(err)
				}
			}
			d, err := a.Ingest(ctx, bytes.NewReader(obj), reassemble.Hint{Path: "plain.bin"})
			if err != nil {
				t.Fatal(err)
			}
			collect(t, other)
			if err := st.SetRef("plain", d.ID); err != nil {
				t.Fatal(err)
			}
			builds(t, a, d.ID, obj)
		})

		t.Run(sto.name+"/open reader", func(t *testing.T) {
			st, other := sto.open(t)
			x, y := noise(3, 1<<20), noise(4, 1<<20)
			dx, dy := putBlob(t, st, x), putBlob(t, st, y)
			r := catRecipe(t, st, append(append([]byte{}, x...), y...), reassemble.RefTo(dx.ID, dx.Size), reassemble.RefTo(dy.ID, dy.Size))
			if _, err := st.PutRecipe(r); err != nil {
				t.Fatal(err)
			}
			if err := st.SetRef("r", r.Target.ID); err != nil {
				t.Fatal(err)
			}
			a := newArchive(t, st, reg(gateAna{}), reassemble.WithLog(t.Logf))
			rc, _, err := a.Open(ctx, r.Target.ID)
			if err != nil {
				t.Fatal(err)
			}
			defer rc.Close()
			head := make([]byte, 1)
			if _, err := io.ReadFull(rc, head); err != nil {
				t.Fatal(err)
			}
			// The ref moves on while the old object is still being read. Another process's
			// GC honours the read's pin once it is written, a moment after the open.
			if err := st.SetRef("r", dx.ID); err != nil {
				t.Fatal(err)
			}
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				if pinned, err := other.Pinned(time.Now()); err == nil && slices.Contains(pinned, r.Target.ID) {
					break
				} else if time.Now().After(deadline) {
					t.Fatalf("the read's pin never reached the other handle: %v", err)
				}
			}
			collect(t, other)
			rest, err := io.ReadAll(rc)
			if err != nil || len(rest) != 2<<20-1 {
				t.Errorf("read %d of %d bytes: %v", len(rest)+1, 2<<20, err)
			}
		})

		// Pack and compact delete a blob once a recipe builds it: a reader that planned to
		// read the blob goes on through the recipe.
		for _, ranged := range []bool{false, true} {
			name := "open reader, blob replaced"
			if ranged {
				name = "range reader, blob replaced"
			}
			t.Run(sto.name+"/"+name, func(t *testing.T) {
				st, other := sto.open(t)
				x, y := noise(5, 1<<20), noise(6, 1<<20)
				dx, dy := putBlob(t, st, x), putBlob(t, st, y)
				whole := append(append([]byte{}, x...), y...)
				r := catRecipe(t, st, whole, reassemble.RefTo(dx.ID, dx.Size), reassemble.RefTo(dy.ID, dy.Size))
				if _, err := st.PutRecipe(r); err != nil {
					t.Fatal(err)
				}
				a := newArchive(t, st, reg(gateAna{}), reassemble.WithLog(t.Logf))
				var rc io.ReadCloser
				var err error
				if ranged {
					rc, err = a.OpenRange(ctx, r.Target.ID, 1000, int64(len(whole))-2000)
				} else {
					rc, _, err = a.Open(ctx, r.Target.ID)
				}
				if err != nil {
					t.Fatal(err)
				}
				defer rc.Close()
				head := make([]byte, 1)
				if _, err := io.ReadFull(rc, head); err != nil {
					t.Fatal(err)
				}
				// y gets a recipe of two halves, and its blob goes, as pack would leave it.
				h1, h2 := putBlob(t, other, y[:len(y)/2]), putBlob(t, other, y[len(y)/2:])
				if _, err := other.PutRecipe(catRecipe(t, other, y, reassemble.RefTo(h1.ID, h1.Size), reassemble.RefTo(h2.ID, h2.Size))); err != nil {
					t.Fatal(err)
				}
				if err := other.TrashBlob(dy.ID, "test"); err != nil {
					t.Fatal(err)
				}
				rest, err := io.ReadAll(rc)
				want := whole[1:]
				if ranged {
					want = whole[1001 : len(whole)-1000]
				}
				if err != nil || !bytes.Equal(rest, want) {
					t.Errorf("read %d of %d bytes after the first: %v", len(rest), len(want), err)
				}
			})
		}
	}
}

// TestHeldChildOutlivesItsReaders: a child two analyses share is held for both, and its
// bytes stay until the last lets go and the last read of them is closed; a plan made on them
// before they went reads the blob instead.
func TestHeldChildOutlivesItsReaders(t *testing.T) {
	for _, tt := range []struct {
		name string
		// settled is how many analyses settle the child; the steps run in order: "plan",
		// "open", "read", "end" (the next analysis to end).
		settled int
		steps   []string
		stored  bool // the child is a blob too
		fails   bool // the read
		inPlace bool // read through its analysis's object, gone as that ends
		built   bool // the child is stored decomposed
	}{
		{"read open as its analysis ends", 1, []string{"plan", "open", "end", "read"}, false, false, false, false},
		{"shared, the first to settle ends before the plan", 2, []string{"end", "plan", "open", "read"}, false, false, false, false},
		{"shared, both end while it is read", 2, []string{"plan", "open", "end", "end", "read"}, false, false, false, false},
		{"planned, then let go: its blob", 1, []string{"plan", "end", "open", "read"}, true, false, false, false},
		{"planned, then let go, not stored", 1, []string{"plan", "end", "open", "read"}, false, true, false, false},
		{"planned, then let go: built", 1, []string{"plan", "end", "open", "read"}, false, false, false, true},
		{"in place, the first ends before the open", 2, []string{"plan", "end", "open", "read"}, false, false, true, false},
		{"in place, the first ends while it is read", 2, []string{"plan", "open", "end", "read"}, false, false, true, false},
		{"in place, both end while it is read: its blob", 2, []string{"plan", "open", "end", "end", "read"}, true, false, true, false},
		{"in place, both end while it is read: built", 2, []string{"plan", "open", "end", "end", "read"}, false, false, true, true},
		{"in place, both end while it is read, not stored", 2, []string{"plan", "open", "end", "end", "read"}, false, true, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() }) // after the archives
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(catOp{}); err != nil {
				t.Fatal(err)
			}
			a := newArchive(t, st, reg)
			child := noise(12, 1<<20)
			if tt.stored {
				putBlob(t, st, child)
			}
			if tt.built {
				d, k := reassemble.NewDigester(reassemble.DefaultHash), len(child)/2
				d.Write(child)
				x, y := putBlob(t, st, child[:k]), putBlob(t, st, child[k:])
				if _, err := st.PutRecipe(&reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(d.Sum()), Op: "cat@1",
					Params: []byte("{}"), Inputs: []reassemble.InputSpec{reassemble.RefTo(x.ID, x.Size), reassemble.RefTo(y.ID, y.Size)}}); err != nil {
					t.Fatal(err)
				}
			}
			var h reassemble.Hash
			var ends []func()
			for range tt.settled {
				var end func()
				var r io.Reader = struct{ io.Reader }{bytes.NewReader(child)} // spooled, as a stream
				parent := &goingReader{r: bytes.NewReader(child)}
				if tt.inPlace {
					r = io.NewSectionReader(parent, 0, int64(len(child)))
				}
				if h, end, err = a.SettleChild(r); err != nil {
					t.Fatal(err)
				}
				ends = append(ends, func() { end(); parent.gone.Store(true) })
			}
			var open func() (io.ReadCloser, error)
			var r io.ReadCloser
			for _, step := range tt.steps {
				switch step {
				case "plan":
					if open, err = a.PlanStored(h); err != nil {
						t.Fatal(err)
					}
				case "open":
					if r, err = open(); err != nil {
						if !tt.fails {
							t.Fatal(err)
						}
						return
					}
					defer r.Close()
				case "end":
					ends[0]()
					ends = ends[1:]
				case "read":
					got, err := io.ReadAll(r)
					if err == nil && !bytes.Equal(got, child) {
						err = errors.New("wrong bytes")
					}
					if (err != nil) != tt.fails {
						t.Errorf("read %d of %d bytes: %v", len(got), len(child), err)
					}
					if tt.fails {
						return
					}
				}
			}
			if tt.fails {
				t.Error("read bytes let go")
			}
		})
	}
}

// goingReader is an object read in place, until it is gone.
type goingReader struct {
	r    io.ReaderAt
	gone atomic.Bool
}

func (g *goingReader) ReadAt(p []byte, off int64) (int, error) {
	if g.gone.Load() {
		return 0, errors.New("read after its analysis")
	}
	return g.r.ReadAt(p, off)
}

// twinAna@2 splits "TWINx" and "TWINy" objects into a body of their own and the member at
// their end, both read in place: x settles the member first, y second, and y's proposal
// waits until x is gone.
type twinAna struct{ xSettled, ySettled, xGone chan struct{} }

const twinMember = 199

func (twinAna) ID() reassemble.OpID { return reassemble.OpID{Name: "twin", Version: 2} }
func (twinAna) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("TWIN"))
}
func (tw twinAna) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	var head [5]byte
	if _, err := obj.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	wait := func(c chan struct{}) error {
		select {
		case <-c:
			return nil
		case <-time.After(5 * time.Second):
			return fmt.Errorf("%c: the twin never came", head[4])
		}
	}
	y := head[4] == 'y'
	if y {
		if err := wait(tw.xSettled); err != nil {
			return nil, err
		}
	}
	in, err := emit.Data(head[:])
	if err != nil {
		return nil, err
	}
	inputs := []reassemble.InputSpec{in}
	at := obj.Size() - twinMember
	for _, s := range []struct {
		name   string
		off, n int64
	}{{"body", 5, at - 5}, {"member", at, twinMember}} {
		in, err := emit.Child(io.NewSectionReader(obj, s.off, s.n), reassemble.Hint{Path: s.name})
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, in)
	}
	if y {
		close(tw.ySettled)
		err = wait(tw.xGone)
	} else {
		close(tw.xSettled)
		err = wait(tw.ySettled)
	}
	return &reassemble.Proposal{Op: catOp{}.ID(), Params: struct{}{}, Inputs: inputs}, err
}

// contentsOp builds the contents its params index.
type contentsOp [][]byte

func (contentsOp) ID() reassemble.OpID                         { return reassemble.OpID{Name: "contents", Version: 1} }
func (contentsOp) Estimate() reassemble.Speed                  { return reassemble.Speed{Throughput: 1e9} }
func (contentsOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (o contentsOp) Build(_ context.Context, _ reassemble.Env, params json.RawMessage, _ []reassemble.Input, _ int64, w io.Writer) error {
	var p struct{ I int }
	if err := json.Unmarshal(params, &p); err != nil {
		return err
	}
	_, err := w.Write(o[p.I])
	return err
}

// TestSharedMemberOutlivesItsParent analyzes two objects sharing a member at once, however
// they are read: the second's proposal is checked by a build once the first, whose member
// was held before its own, is gone.
func TestSharedMemberOutlivesItsParent(t *testing.T) {
	for _, parents := range []string{"built", "blobs", "files"} {
		t.Run(parents, func(t *testing.T) {
			dir := t.TempDir()
			st, err := fsstore.Init(filepath.Join(dir, "store"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() }) // after the archives
			member := noise(20, twinMember)
			putBlob(t, st, member) // stored already: a new one becomes a blob, and is not held
			contents := contentsOp{
				slices.Concat([]byte("TWINx"), noise(21, 300<<10), member),
				slices.Concat([]byte("TWINy"), noise(22, 300<<10), member)}
			x, y := sha256of(contents[0]), sha256of(contents[1])
			tw := twinAna{make(chan struct{}), make(chan struct{}), make(chan struct{})}
			reg := reassemble.NewRegistry()
			if err := errors.Join(reg.RegisterOp(catOp{}), reg.RegisterOp(contents), reg.RegisterAnalyzer(tw, 10)); err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var rejected []reassemble.Rejected
			a := newArchive(t, st, reg, reassemble.WithRebuildAll(true), reassemble.WithBuildCache(0), reassemble.WithConcurrency(4), reassemble.WithProgressMin(1),
				reassemble.WithObserver(func(e reassemble.Event) {
					switch e := e.(type) {
					case reassemble.TaskEnded:
						if e.Status.Kind == "object" && e.Status.Name == x.String() {
							close(tw.xGone)
						}
					case reassemble.Rejected:
						mu.Lock()
						rejected = append(rejected, e)
						mu.Unlock()
					}
				}))
			ctx := context.Background()
			switch parents {
			case "files":
				var wg sync.WaitGroup
				for i, c := range contents {
					p := filepath.Join(dir, fmt.Sprint(i))
					if err := os.WriteFile(p, c, 0o644); err != nil {
						t.Fatal(err)
					}
					wg.Go(func() {
						f, err := os.Open(p)
						if err == nil {
							_, err = a.Ingest(ctx, f, reassemble.Hint{})
							f.Close()
						}
						if err != nil {
							t.Error(err)
						}
						if i == 0 {
							close(tw.xGone)
						}
					})
				}
				wg.Wait()
			case "blobs":
				for _, c := range contents {
					putBlob(t, st, c)
				}
			case "built":
				for i, c := range contents {
					dg := reassemble.NewDigester(reassemble.DefaultHash)
					dg.Write(c)
					if _, err := st.PutRecipe(&reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(dg.Sum()), Op: "contents@1",
						Params: fmt.Appendf(nil, `{"I":%d}`, i), Inputs: []reassemble.InputSpec{}, Meta: &reassemble.Meta{Analyzer: "twin@1"}}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if parents != "files" {
				if _, err := a.Rescan(ctx); err != nil {
					t.Fatal(err)
				}
			}
			for _, r := range rejected {
				t.Errorf("%s rejected (retry %v): %v", r.ID, r.Retry, r.Err)
			}
			for _, h := range []reassemble.Hash{x, y} {
				rs, err := st.Recipes(h)
				if err != nil || !slices.ContainsFunc(rs, func(r *reassemble.Recipe) bool { return r.Op == "cat@1" }) {
					t.Errorf("%s was not decomposed: %d recipes, %v", h, len(rs), err)
				}
			}
		})
	}
}

// TestFirstOpenStallsNoOne has another process hold the store's write lock while readers
// open objects, one for the first time: none waits for the lock, the new pin holds off this
// process's GC at once, and reaches the other process once the lock is free.
func TestFirstOpenStallsNoOne(t *testing.T) {
	dir := t.TempDir()
	st, err := fsstore.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	other, err := fsstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close(); other.Close() })
	x, y := noise(10, 64<<10), noise(11, 64<<10)
	dx, dy := putBlob(t, st, x), putBlob(t, st, y)
	a := newArchive(t, st, reassemble.NewRegistry())
	ctx := context.Background()
	read := func(h reassemble.Hash, want []byte) error {
		r, err := a.OpenRange(ctx, h, 0, int64(len(want)))
		if err != nil {
			return err
		}
		defer r.Close()
		got, err := io.ReadAll(r)
		if err == nil && !bytes.Equal(got, want) {
			err = errors.New("wrong bytes")
		}
		return err
	}
	if err := read(dy.ID, y); err != nil { // y's pin is written, and lingers
		t.Fatal(err)
	}

	locked, unlock := make(chan struct{}), make(chan struct{})
	held := make(chan error, 1)
	go func() {
		held <- other.Batch(func() error {
			if err := other.AddNote("test", []string{"held"}); err != nil {
				return err
			}
			close(locked)
			<-unlock
			return nil
		})
	}()
	<-locked
	var once sync.Once
	release := func() { once.Do(func() { close(unlock) }) }
	defer release() // a failure below still lets the batch end
	// Neither x's first open, whose pin is not written yet, nor y's waits for the lock.
	reads := make(chan error, 3)
	for _, r := range []struct {
		h    reassemble.Hash
		want []byte
	}{{dx.ID, x}, {dx.ID, x}, {dy.ID, y}} {
		go func() { reads <- read(r.h, r.want) }()
	}
	for range 3 {
		select {
		case err := <-reads:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a read waited for another process's write lock")
		}
	}
	if pinned, err := st.Pinned(time.Now()); err != nil || !slices.Contains(pinned, dx.ID) {
		t.Errorf("x is not pinned for this process's GC: %v, %v", pinned, err)
	}
	release()
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		pinned, err := other.Pinned(time.Now())
		if err == nil && slices.Contains(pinned, dx.ID) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("x's pin never reached the other process: %v, %v", pinned, err)
		}
	}
}

// TestPinLapsesAtOnce lets go of a pin already written while another process holds the write
// lock: this process's GC no longer counts it, though the store still has it pinned.
func TestPinLapsesAtOnce(t *testing.T) {
	dir := t.TempDir()
	st, err := fsstore.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() }) // after the archives
	other, err := fsstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	h := reassemble.Hash{1}
	pinned := func(st *fsstore.Store) bool {
		hs, err := st.Pinned(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(hs, h)
	}
	st.PinSoon("r", []reassemble.Hash{h}, time.Now().Add(time.Hour))
	for deadline := time.Now().Add(5 * time.Second); !pinned(other); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the pin was never written")
		}
	}
	if err := other.Batch(func() error {
		if err := other.AddNote("test", []string{"held"}); err != nil {
			return err
		}
		st.PinSoon("r", []reassemble.Hash{h}, time.Now())
		if pinned(st) {
			t.Error("pinned once let go of")
		}
		time.Sleep(50 * time.Millisecond) // the lapse's write begins, and waits for the lock
		for range 2 {
			if pinned(st) {
				t.Error("pinned while the lapse waits to be written")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); pinned(other); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the lapse was never written")
		}
	}
}

// TestCloseStopsRenewer has a read start the archive's pin renewer: Close stops it, and the
// archive starts no other, so nothing touches the store once it is closed.
func TestCloseStopsRenewer(t *testing.T) {
	st := memstore.New()
	d := putBlob(t, st, noise(12, 1000))
	a := reassemble.New(st, reassemble.NewRegistry())
	ctx := context.Background()
	if err := a.Build(ctx, d.ID, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !reassemble.Renewing(a) {
		t.Fatal("no renewer after a read")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.Build(ctx, d.ID, io.Discard); err != nil {
		t.Fatal(err)
	}
	if reassemble.Renewing(a) {
		t.Error("a renewer after Close")
	}
}

// ctlAna decomposes a "CTL"-headed object, whose fourth byte names it, into its header and two
// halves, storing the first half and then calling the hook for that name: a point inside the
// work where a test lets other work run, or fails this one.
type ctlAna struct{ hooks *sync.Map }

func (ctlAna) ID() reassemble.OpID { return reassemble.OpID{Name: "ctl", Version: 1} }
func (ctlAna) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return len(head) > 4 && bytes.HasPrefix(head, []byte("CTL"))
}
func (c ctlAna) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	buf := make([]byte, obj.Size())
	if _, err := obj.ReadAt(buf, 0); err != nil && err != io.EOF {
		return nil, err
	}
	body := buf[4:]
	hin, err := emit.Data(buf[:4])
	if err != nil {
		return nil, err
	}
	first, err := emit.Child(bytes.NewReader(body[:len(body)/2]), reassemble.Hint{Path: "first"})
	if err != nil {
		return nil, err
	}
	if h, ok := c.hooks.Load(buf[3]); ok {
		if err := h.(func(context.Context) error)(ctx); err != nil {
			return nil, err
		}
	}
	second, err := emit.Child(bytes.NewReader(body[len(body)/2:]), reassemble.Hint{Path: "second"})
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{Op: catOp{}.ID(), Params: struct{}{}, Inputs: []reassemble.InputSpec{hin, first, second}}, nil
}

type nopAna struct{}

func (nopAna) ID() reassemble.OpID                       { return reassemble.OpID{Name: "nop", Version: 1} }
func (nopAna) Sniff([]byte, int64, reassemble.Hint) bool { return false }
func (nopAna) Analyze(context.Context, reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) {
	return nil, errors.New("nop")
}

// TestConcurrentWork runs an Ingest and a Rescan, and two Ingests, on one Archive at once,
// each in a batch of its own: one's failure leaves the other's objects and refs standing and
// the other able to finish, and a rescan replacing a blob an ingest found stored leaves the
// object buildable.
func TestConcurrentWork(t *testing.T) {
	defer reassemble.SetCheckpointEvery(30 * time.Millisecond)()
	obj := func(id byte, seed uint64) []byte { return append([]byte{'C', 'T', 'L', id}, noise(seed, 48<<10)...) }
	// An object that fails its work: its hook waits for other, then cancels the work's context.
	tests := []struct {
		name string
		run  func(t *testing.T, e *concEnv)
	}{
		{"ingest beside a rescan that fails", func(t *testing.T, e *concEnv) {
			r, i := obj(1, 1), obj(2, 2)
			rd := e.seed(t, r)
			rctx, cancel := context.WithCancel(context.Background())
			rescanning, ingesting := make(chan struct{}), make(chan struct{})
			e.hook(1, func(context.Context) error { close(rescanning); <-ingesting; cancel(); return rctx.Err() })
			e.hook(2, func(context.Context) error { close(ingesting); <-rescanning; return nil })
			rescanned := e.rescan(rctx)
			id, err := e.a.Ingest(context.Background(), bytes.NewReader(i), reassemble.Hint{Path: "i"})
			if err != nil {
				t.Fatalf("ingest beside a failing rescan: %v", err)
			}
			e.ref(t, "i", id.ID)
			if err := <-rescanned; err == nil {
				t.Error("the rescan was cancelled and did not fail")
			}
			e.builds(t, id.ID, i)
			e.builds(t, rd.ID, r)
			if _, err := e.st.BlobSize(rd.ID); err != nil {
				t.Errorf("the failed rescan's replacement was kept: %v", err)
			}
		}},
		{"rescan beside an ingest that fails", func(t *testing.T, e *concEnv) {
			r, i := obj(1, 3), obj(2, 4)
			rd := e.seed(t, r)
			ictx, cancel := context.WithCancel(context.Background())
			rescanning, ingesting := make(chan struct{}), make(chan struct{})
			e.hook(2, func(context.Context) error { close(ingesting); <-rescanning; cancel(); return ictx.Err() })
			e.hook(1, func(context.Context) error { close(rescanning); <-ingesting; return nil })
			rescanned := e.rescan(context.Background())
			if _, err := e.a.Ingest(ictx, bytes.NewReader(i), reassemble.Hint{Path: "i"}); err == nil {
				t.Error("the ingest was cancelled and did not fail")
			}
			if err := <-rescanned; err != nil {
				t.Fatalf("rescan beside a failing ingest: %v", err)
			}
			e.builds(t, rd.ID, r)
			// The rescan decomposed it: the whole is built, not kept as a blob.
			if _, err := e.st.BlobSize(rd.ID); err == nil {
				t.Error("the rescanned blob is still stored whole")
			}
			if ok, _ := e.a.Exists(e.digest(i).ID); ok {
				t.Error("the failed ingest's object is stored")
			}
		}},
		{"two ingests, one fails", func(t *testing.T, e *concEnv) {
			x, y := obj(1, 5), obj(2, 6)
			xctx, cancel := context.WithCancel(context.Background())
			xin, yin := make(chan struct{}), make(chan struct{})
			e.hook(1, func(context.Context) error { close(xin); <-yin; cancel(); return xctx.Err() })
			e.hook(2, func(context.Context) error { close(yin); <-xin; return nil })
			failed := make(chan error, 1)
			go func() {
				_, err := e.a.Ingest(xctx, bytes.NewReader(x), reassemble.Hint{Path: "x"})
				failed <- err
			}()
			d, err := e.a.Ingest(context.Background(), bytes.NewReader(y), reassemble.Hint{Path: "y"})
			if err != nil {
				t.Fatalf("ingest beside a failing ingest: %v", err)
			}
			if err := <-failed; err == nil {
				t.Error("the cancelled ingest did not fail")
			}
			e.ref(t, "y", d.ID)
			e.builds(t, d.ID, y)
			if ok, _ := e.a.Exists(e.digest(x).ID); ok {
				t.Error("the failed ingest's object is stored")
			}
		}},
		{"rescan replaces a blob an ingest found stored", func(t *testing.T, e *concEnv) {
			r := obj(1, 7)
			rd := e.seed(t, r)
			rescanning, release := make(chan struct{}), make(chan struct{})
			e.hook(1, func(context.Context) error { close(rescanning); <-release; return nil })
			rescanned := e.rescan(context.Background())
			<-rescanning
			// Found stored whole, with the rescan's replacement for it uncommitted.
			d, err := e.a.Ingest(context.Background(), bytes.NewReader(r), reassemble.Hint{Path: "again"})
			if err != nil || d.ID != rd.ID {
				t.Fatalf("ingest of a stored blob: %v, %v", d.ID, err)
			}
			e.ref(t, "again", d.ID)
			close(release)
			if err := <-rescanned; err != nil {
				t.Fatal(err)
			}
			if _, err := e.st.BlobSize(rd.ID); err == nil {
				t.Error("the blob was not replaced")
			}
			e.builds(t, rd.ID, r)
			if _, err := e.a.Verify(context.Background(), rd.ID, true); err != nil {
				t.Error(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			hooks := &sync.Map{}
			plain := reassemble.NewRegistry()
			full := reassemble.NewRegistry()
			for _, r := range []*reassemble.Registry{plain, full} {
				if err := r.RegisterOp(catOp{}); err != nil {
					t.Fatal(err)
				}
			}
			// ctl runs first, and nop after it: a cancelled context ends the work between them.
			if err := errors.Join(full.RegisterAnalyzer(ctlAna{hooks}, 10), full.RegisterAnalyzer(nopAna{}, 5)); err != nil {
				t.Fatal(err)
			}
			e := &concEnv{
				st: st, hooks: hooks,
				plain: newArchive(t, st, plain),
				a:     newArchive(t, st, full, reassemble.WithLog(t.Logf), reassemble.WithConcurrency(2)),
			}
			tt.run(t, e)
		})
	}
}

type concEnv struct {
	st    *fsstore.Store
	hooks *sync.Map
	plain *reassemble.Archive // no analyzer: what it ingests is stored whole
	a     *reassemble.Archive
}

func (e *concEnv) hook(id byte, f func(context.Context) error) { e.hooks.Store(id, f) }

func (e *concEnv) digest(b []byte) reassemble.Digests { return e.st.Identity().Digests(b) }

// seed stores b whole and refs it.
func (e *concEnv) seed(t *testing.T, b []byte) reassemble.Digests {
	t.Helper()
	d, err := e.plain.Ingest(context.Background(), bytes.NewReader(b), reassemble.Hint{Path: "seed"})
	if err != nil {
		t.Fatal(err)
	}
	e.ref(t, fmt.Sprintf("seed/%x", d.ID[:4]), d.ID)
	return d
}

func (e *concEnv) ref(t *testing.T, name string, h reassemble.Hash) {
	t.Helper()
	if err := e.st.SetRef(name, h); err != nil {
		t.Fatal(err)
	}
}

// rescan runs a rescan on e.a in the background.
func (e *concEnv) rescan(ctx context.Context) <-chan error {
	c := make(chan error, 1)
	go func() {
		_, err := e.a.Rescan(ctx)
		c <- err
	}()
	return c
}

func (e *concEnv) builds(t *testing.T, h reassemble.Hash, want []byte) {
	t.Helper()
	var got bytes.Buffer
	if err := e.a.Build(context.Background(), h, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
		t.Errorf("build %s: %d bytes, %v", h, got.Len(), err)
	}
}

// anchorWatch calls added after each AddAnchors, through its batches' views too, and counts
// blobs opened.
type anchorWatch struct {
	*fsstore.Store
	added  func()
	opened *atomic.Int64
}

func (w anchorWatch) BatchScope(fn func(reassemble.Store) error) error {
	return w.Store.BatchScope(func(s reassemble.Store) error { return fn(anchorWatch{s.(*fsstore.Store), w.added, w.opened}) })
}

func (w anchorWatch) AddAnchors(h reassemble.Hash, keys []uint64, scale int) error {
	err := w.Store.AddAnchors(h, keys, scale)
	w.added()
	return err
}

func (w anchorWatch) OpenBlob(h reassemble.Hash) (reassemble.Blob, error) {
	w.opened.Add(1)
	return w.Store.OpenBlob(h)
}

// TestSignCommitsAsItGoes: pack's signing commits as it goes, so a pin renewal waiting on the
// write lock gets in while it runs, and a pass stopped part-way leaves what the next one
// finishes. An anchor index built otherwise is rebuilt from the signatures, reading no blob.
func TestSignCommitsAsItGoes(t *testing.T) {
	defer reassemble.SetSignCommit(1)()
	st, err := fsstore.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	reg := reassemble.NewRegistry()
	if err := reg.RegisterOp(catOp{}); err != nil {
		t.Fatal(err)
	}
	reg.SetDiffer(noDiffer{})
	var blobs [][]byte
	for i := range 4 {
		b := noise(uint64(100+i), 4<<20) // ~512 keys, sampled
		blobs = append(blobs, b)
		if _, err := newArchive(t, st, reg).Ingest(context.Background(), bytes.NewReader(b), reassemble.Hint{Path: fmt.Sprintf("b%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	indexed := func(t *testing.T) {
		t.Helper()
		for _, b := range blobs {
			h := st.Identity().Digests(b).ID
			sig, err := st.Signature(h)
			if err != nil || len(sig) == 0 {
				t.Fatalf("%s unsigned: %v", h, err)
			}
			_, keys := anchors.Points(b)
			if hs, err := st.AnchorHolders(keys, 1, 8, 8); err != nil || !slices.Equal(hs, []reassemble.Hash{h}) {
				t.Fatalf("%s: its keys are held by %v, %v", h, hs, err)
			}
		}
	}
	for _, run := range []string{"stopped", "finished", "index dropped"} {
		if run == "index dropped" {
			// As a store from before sampling opens: the index empty, its note absent.
			for _, b := range blobs {
				if err := st.AddAnchors(st.Identity().Digests(b).ID, nil, 1); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.DeleteNote("anchor-index", "sample 256"); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		var calls, renewedAt, opened atomic.Int64
		renewed := make(chan struct{})
		w := anchorWatch{st, func() {
			switch calls.Add(1) {
			case 1:
				go func() {
					st.RenewPins("other", time.Now()) // through the root handle, as the renewer writes
					renewedAt.Store(calls.Load())
					close(renewed)
				}()
				time.Sleep(20 * time.Millisecond) // queued behind this write
			case 2:
				if run == "stopped" {
					cancel()
				}
			}
		}, &opened}
		var reindexed []reassemble.TaskStatus
		rep, err := newArchive(t, w, reg, reassemble.WithConcurrency(1), reassemble.WithObserver(func(e reassemble.Event) {
			if te, ok := e.(reassemble.TaskEnded); ok && te.Status.Kind == "reindex" {
				reindexed = append(reindexed, te.Status)
			}
		})).Pack(ctx)
		cancel()
		if (run == "stopped") != (err != nil) {
			t.Fatalf("pack, %s: %+v, %v", run, rep, err)
		}
		if calls.Load() == 0 {
			t.Fatalf("%s: no anchors written", run)
		}
		<-renewed
		if n := renewedAt.Load(); n > 2 {
			t.Errorf("%s: the renewal waited out %d of %d objects' anchors", run, n, calls.Load())
		}
		// The index is built from the signatures on a store's first pack, and when dropped: a
		// task counting every object at a path.
		if want := run != "finished"; (len(reindexed) == 1) != want || want && (reindexed[0].Done != int64(len(blobs)) || reindexed[0].Total != int64(len(blobs))) {
			t.Errorf("%s: reindex tasks %+v", run, reindexed)
		}
		if run == "index dropped" && (rep.Signed != 0 || calls.Load() != int64(len(blobs)) || opened.Load() != 0) {
			t.Errorf("rebuilt the index for %d objects, signing %d, opening %d blobs; want %d, none, none", calls.Load(), rep.Signed, opened.Load(), len(blobs))
		}
	}
	indexed(t)
}

// noDiffer makes no delta worth storing.
type noDiffer struct{}

func (noDiffer) Op() reassemble.OpID { return reassemble.OpID{Name: "nodiff", Version: 1} }
func (noDiffer) Diff(_, target []byte) ([]byte, any, error) {
	return slices.Clone(target), struct{}{}, nil
}

// TestSyntheticBesideBatch has a batch that commits only at its end, as pack's do, note an
// object while another batch's note waits for the write lock the first holds: a lock both
// take, held over the write, would stop them for good.
func TestSyntheticBesideBatch(t *testing.T) {
	mark := func(a *reassemble.Archive, h reassemble.Hash) error { return a.MarkSynthetic(h) }
	found := func(a *reassemble.Archive, h reassemble.Hash) error {
		was, err := a.FoundReal(h)
		if err == nil && !was {
			err = errors.New("not synthetic")
		}
		return err
	}
	for _, tc := range []struct {
		name          string
		first, second func(*reassemble.Archive, reassemble.Hash) error
		want          []reassemble.Hash // synthetic after
	}{
		{"mark, mark", mark, mark, []reassemble.Hash{{1}, {2}, {3}}},
		{"mark, found", mark, found, []reassemble.Hash{{1}, {3}}},
		{"found, mark", found, mark, []reassemble.Hash{{2}, {3}}},
		{"found, found", found, found, []reassemble.Hash{{3}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			a := reassemble.New(st, reassemble.NewRegistry())
			for _, h := range []reassemble.Hash{{1}, {2}} {
				if err := a.MarkSynthetic(h); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 2)
			go func() {
				done <- a.Batch(func(b *reassemble.Archive) error {
					if err := b.MarkSynthetic(reassemble.Hash{3}); err != nil { // takes the write lock
						return err
					}
					go func() {
						done <- a.Batch(func(c *reassemble.Archive) error { return tc.second(c, reassemble.Hash{2}) })
					}()
					<-b.WriterWaits()
					return tc.first(b, reassemble.Hash{1})
				})
			}()
			for range 2 {
				select {
				case err := <-done:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(20 * time.Second):
					t.Fatal("the batches wait for each other")
				}
			}
			for name, a := range map[string]*reassemble.Archive{"cached": a, "stored": reassemble.New(st, reassemble.NewRegistry())} {
				got, err := a.SyntheticSet()
				if err != nil {
					t.Fatal(err)
				}
				want := map[reassemble.Hash]bool{}
				for _, h := range tc.want {
					want[h] = true
				}
				if !maps.Equal(got, want) {
					t.Errorf("%s: synthetic %v, want %v", name, got, want)
				}
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestChildAsyncQueued has a parent of three children and one slot, which the first takes: the
// second runs on the parent's own goroutine, and the third in the slot once the first is done,
// though the second is not.
func TestChildAsyncQueued(t *testing.T) {
	errStop := errors.New("the parent gave up")
	for _, tt := range []struct {
		name  string
		fails bool // the parent, before it waits for any
		want  []string
	}{
		{"waited for", false, []string{"0", "1", "2"}},
		{"given up", true, []string{"0"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			started := [3]chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})}
			gaveUp := make(chan struct{})
			await := func(what string, c <-chan struct{}) {
				select {
				case <-c:
				case <-time.After(10 * time.Second):
					t.Errorf("%s never came", what)
				}
			}
			var mu sync.Mutex
			var ran []string
			child := namedAna{proposeAna{func(o reassemble.Object, _ reassemble.Emitter) (*reassemble.Proposal, error) {
				i := int(o.Hint().Path[0] - '0')
				mu.Lock()
				ran = append(ran, o.Hint().Path)
				mu.Unlock()
				close(started[i])
				switch {
				case tt.fails:
					await("the parent's end", gaveUp)
				case i == 0:
					await("the second child", started[1])
				case i == 1:
					await("the third child, beside the second", started[2])
				}
				return nil, errors.New("not decomposed")
			}}, "child", "CHD"}
			parent := namedAna{proposeAna{func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
				segs := []splice.Segment{{0, 0, 3}}
				h, err := emit.Data([]byte("PAR"))
				if err != nil {
					return nil, err
				}
				ins := []reassemble.InputSpec{h}
				var waits []func() (reassemble.InputSpec, error)
				for i := range 3 {
					waits = append(waits, emit.ChildAsync(io.NewSectionReader(o, int64(3+1000*i), 1000), reassemble.Hint{Path: fmt.Sprint(i)}))
				}
				if tt.fails {
					await("the first child", started[0])
					time.AfterFunc(50*time.Millisecond, func() { close(gaveUp) }) // once it is cancelled
					return nil, errStop
				}
				for i, w := range waits {
					in, err := w()
					if err != nil {
						return nil, err
					}
					ins, segs = append(ins, in), append(segs, splice.Segment{int64(i + 1), 0, 1000})
				}
				return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: segs}, Inputs: ins}, nil
			}}, "parent", "PAR"}
			reg := reassemble.NewRegistry()
			if err := errors.Join(reg.RegisterOp(splice.Op{}), reg.RegisterAnalyzer(child, 0), reg.RegisterAnalyzer(parent, 0)); err != nil {
				t.Fatal(err)
			}
			obj := []byte("PAR")
			for i := range 3 {
				obj = append(append(obj, "CHD"...), noise(uint64(i), 997)...)
			}
			a := newArchive(t, memstore.New(), reg, reassemble.WithConcurrency(2))
			d, err := a.Ingest(context.Background(), bytes.NewReader(obj), reassemble.Hint{})
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := a.Build(context.Background(), d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), obj) {
				t.Errorf("build: %d bytes, %v", got.Len(), err)
			}
			slices.Sort(ran)
			if !slices.Equal(ran, tt.want) {
				t.Errorf("ran %v, want %v", ran, tt.want)
			}
		})
	}
}
