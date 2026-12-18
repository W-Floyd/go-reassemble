package reassemble_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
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
			// The ref moves on while the old object is still being read.
			if err := st.SetRef("r", dx.ID); err != nil {
				t.Fatal(err)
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
				if err := other.DeleteBlob(dy.ID); err != nil {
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

// TestFirstOpenStallsNoOne has another process hold the store's write lock while a reader
// opens an object for the first time, which must wait to pin it: a read of an object already
// pinned does not wait with it, and a second reader of the waiting object waits for its pin.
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
	firsts := make(chan error, 2)
	for range 2 { // two readers of x: both wait for its pin
		go func() { firsts <- read(dx.ID, x) }()
	}
	time.Sleep(100 * time.Millisecond) // the first open is waiting for the lock
	done := make(chan error, 1)
	go func() { done <- read(dy.ID, y) }()
	waited := false
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("a read of a pinned object waited for another object's first open")
		waited = true
	}
	select {
	case err := <-firsts:
		t.Errorf("x read before its pin was written: %v", err)
	default:
	}
	close(unlock)
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-firsts; err != nil {
			t.Error(err)
		}
	}
	if waited {
		if err := <-done; err != nil {
			t.Errorf("y's read: %v", err)
		}
	}
	pinned, err := other.Pinned(time.Now())
	if err != nil || !slices.Contains(pinned, dx.ID) {
		t.Errorf("x is not pinned: %v, %v", pinned, err)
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
