package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// A provisional proposal is stored unchecked with the object's bytes kept, and never built
// from; the proof pass builds it, and releases the bytes if it gives the object, or drops it.
// Without a hold granted, a proposal is checked at ingest as any other.
func TestProvisional(t *testing.T) {
	// Three range table groups: a range proves those it covers.
	a, b := bytes.Repeat([]byte("a"), 300<<10), bytes.Repeat([]byte("b"), 300<<10)
	obj := slices.Concat([]byte("OBJ head"), a, b)
	group := int64(256 << 10)
	// propose builds the object from head, a, and tail, with b's length.
	propose := func(head string, tail []byte, ask, provisional bool) func(reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) {
		return func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			held := ask && emit.HoldForProof(o.Size())
			h, err := emit.Data([]byte(head))
			if err != nil {
				return nil, err
			}
			// Copies: the layout proof at ingest compares their bytes.
			ia, err := emit.Child(bytes.NewReader(a), reassemble.Hint{})
			if err != nil {
				return nil, err
			}
			ib, err := emit.Child(bytes.NewReader(tail), reassemble.Hint{})
			if err != nil {
				return nil, err
			}
			return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: []splice.Segment{{0, 0, 8}, {1, 0, int64(len(a))}, {2, 0, int64(len(b))}}},
				Inputs: []reassemble.InputSpec{h, ia, ib}, Provisional: held || provisional}, nil
		}
	}
	for _, tt := range []struct {
		name    string
		hold    int64 // WithProofHold
		propose func(reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error)
		// held: the recipe stored provisional, bytes kept; stored: a recipe after the proof
		held, stored bool
		by           string // what proves it: Prove, Verify, a whole read (Build), or ranges
		early        bool   // disproven by the first range, its first group wrong
		had          bool   // the bytes were stored before they were kept for the proof
		rot          bool   // the bytes kept change in the last group before the proof
	}{
		{"held, then proven", 1 << 20, propose("OBJ head", b, true, false), true, true, "prove", false, false, false},
		{"held, then disproven", 1 << 20, propose("OBJ HEAD", b, true, false), true, false, "prove", true, false, false},
		{"held, then proven by verify", 1 << 20, propose("OBJ head", b, true, false), true, true, "verify", false, false, false},
		{"held, then disproven by verify", 1 << 20, propose("OBJ HEAD", b, true, false), true, false, "verify", true, false, false},
		{"held, then proven by a read", 1 << 20, propose("OBJ head", b, true, false), true, true, "read", false, false, false},
		{"held, then disproven by a read", 1 << 20, propose("OBJ HEAD", b, true, false), true, false, "read", true, false, false},
		{"held, then disproven at its end", 1 << 20, propose("OBJ head", slices.Concat(b[:len(b)-1], []byte("c")), true, false), true, false, "prove", false, false, false},
		{"held, then disproven at its end by verify", 1 << 20, propose("OBJ head", slices.Concat(b[:len(b)-1], []byte("c")), true, false), true, false, "verify", false, false, false},
		{"held, then proven by ranges", 1 << 20, propose("OBJ head", b, true, false), true, true, "ranges", false, false, false},
		{"held, then disproven by a range", 1 << 20, propose("OBJ head", slices.Concat(b[:len(b)-1], []byte("c")), true, false), true, false, "ranges", false, false, false},
		{"held, then disproven partway by a read", 1 << 20, propose("OBJ head", slices.Concat(b[:len(b)-1], []byte("c")), true, false), true, false, "read", false, false, false},
		{"no hold: checked at ingest", 0, propose("OBJ head", b, true, false), false, true, "prove", false, false, false},
		{"no hold: refused at ingest", 0, propose("OBJ HEAD", b, true, false), false, false, "prove", false, false, false},
		{"over the hold: refused at ingest", 100, propose("OBJ HEAD", b, true, false), false, false, "prove", false, false, false},
		{"provisional without asking: refused at ingest", 1 << 20, propose("OBJ HEAD", b, false, true), false, false, "prove", false, false, false},
		{"held, stored before, then proven", 1 << 20, propose("OBJ head", b, true, false), true, true, "prove", false, true, false},
		{"held, stored before, then disproven", 1 << 20, propose("OBJ HEAD", b, true, false), true, false, "prove", true, true, false},
		{"held, its bytes changed, then proven", 1 << 20, propose("OBJ head", b, true, false), true, true, "prove", false, false, true},
		{"held, its bytes changed, then proven by verify", 1 << 20, propose("OBJ head", b, true, false), true, true, "verify", false, false, true},
		{"held, its bytes changed, then proven by a read", 1 << 20, propose("OBJ head", b, true, false), true, true, "read", false, false, true},
		{"held, its bytes changed, then proven by ranges", 1 << 20, propose("OBJ head", b, true, false), true, true, "ranges", false, false, true},
	} {
		// The range table's leaves prove themselves in a BLAKE3 store, and are trusted as
		// recorded in a SHA-256 one: ranges prove recipes in both.
		for _, id := range []reassemble.HashAlgo{reassemble.HashBLAKE3, reassemble.HashSHA256} {
			t.Run(string(id)+"/"+tt.name, func(t *testing.T) {
				ctx := context.Background()
				reg := reassemble.NewRegistry()
				reg.RegisterOp(splice.Op{})
				st := memstore.NewWith(id)
				propose := tt.propose
				if tt.had {
					propose = func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
						st.PutBlob(obj)
						return tt.propose(o, emit)
					}
				}
				if err := reg.RegisterAnalyzer(proposeAna{propose}, 0); err != nil {
					t.Fatal(err)
				}
				// Left provisional by the ingest, for what follows to prove.
				var proving []reassemble.TaskStatus // Prove's task, counting what it settles
				var stored []reassemble.Stored
				var settled []reassemble.Event
				arc := newArchive(t, st, reg, reassemble.WithLog(t.Logf), reassemble.WithProofHold(tt.hold), reassemble.WithIngestProofs(false),
					reassemble.WithObserver(func(e reassemble.Event) {
						if te, ok := e.(reassemble.TaskEnded); ok && te.Status.Kind == "prove" {
							proving = append(proving, te.Status)
						}
						switch se := e.(type) {
						case reassemble.Stored:
							stored = append(stored, se)
						case reassemble.Proven, reassemble.Disproven:
							settled = append(settled, se)
						}
					}))
				d, err := arc.Ingest(ctx, bytes.NewReader(obj), reassemble.Hint{})
				if err != nil {
					t.Fatal(err)
				}
				// Observed once, as what it was stored as.
				var mine []reassemble.Stored
				for _, se := range stored {
					if se.ID == d.ID {
						mine = append(mine, se)
					}
				}
				if len(mine) != 1 || mine[0].Provisional != tt.held || tt.held && mine[0].Recipe == "" {
					t.Errorf("observed stored %+v; want once, provisional %v", mine, tt.held)
				}
				read := func(when string) {
					var got bytes.Buffer
					if err := arc.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), obj) {
						t.Errorf("%s: built %q, %v", when, got.Bytes(), err)
					}
				}
				state := func() (recipes int, blob bool) {
					rs, err := st.Recipes(d.ID)
					if err != nil {
						t.Fatal(err)
					}
					_, err = st.BlobSize(d.ID)
					return len(rs), err == nil
				}
				recipes, blob := state()
				if tt.held && (recipes != 1 || !blob) {
					t.Errorf("after ingest: %d recipes, blob %v; want the recipe and the bytes kept", recipes, blob)
				}
				readRange := func(off, n int64) {
					r, err := arc.OpenRange(ctx, d.ID, off, n)
					if err != nil {
						t.Fatal(err)
					}
					defer r.Close()
					if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, obj[off:off+n]) {
						t.Errorf("range [%d, +%d): %d bytes, %v", off, n, len(got), err)
					}
				}
				// A range in the first group proves that group alone, or disproves the recipe.
				readRange(10, 50)
				if r2, b2 := state(); tt.early && (r2 != 0 || !b2) {
					t.Errorf("after a wrong range: %d recipes, blob %v; want the recipe gone, the bytes kept", r2, b2)
				} else if !tt.early && (r2 != recipes || b2 != blob) {
					t.Errorf("after a range: %d recipes, blob %v; want them unchanged", r2, b2)
				}
				if tt.rot {
					spoil(t, st, d, obj, len(obj)-20)
				}
				switch tt.by {
				case "ranges": // the rest, in two ranges over the last two groups
					readRange(group+5, group)
					readRange(int64(len(obj))-10, 10)
				case "read": // the bytes right, even when the recipe is disproven on the way
					read("the proving read")
				case "verify":
					if _, err := arc.Verify(ctx, d.ID, false); err != nil {
						t.Errorf("verify: %v", err)
					}
				default:
					rep, err := arc.Prove(ctx)
					if err != nil {
						t.Fatal(err)
					}
					if want := tt.held && tt.stored; rep.Proven != map[bool]int{true: 1}[want] {
						t.Errorf("proven %d, want %v", rep.Proven, want)
					}
					if want := tt.held && !tt.stored && !tt.early; rep.Disproven != map[bool]int{true: 1}[want] {
						t.Errorf("disproven %d, want %v", rep.Disproven, want)
					}
					if settled := int64(rep.Proven + rep.Disproven); len(proving) != 1 || proving[0].Unit != "objects" || proving[0].Done != settled || proving[0].Total != settled {
						t.Errorf("prove's task: %+v; want %d objects of %d", proving, settled, settled)
					}
				}
				recipes, blob = state()
				if (recipes == 1) != tt.stored || blob == tt.stored {
					t.Errorf("after the proof: %d recipes, blob %v; want a recipe %v, the bytes %v", recipes, blob, tt.stored, !tt.stored)
				}
				read("after the proof")
				var want []reassemble.Event
				switch {
				case tt.held && tt.stored && tt.had:
					want = []reassemble.Event{reassemble.Proven{ID: d.ID, Recipe: splice.ID.String(), Trashed: d.Size}}
				case tt.held && tt.stored:
					want = []reassemble.Event{reassemble.Proven{ID: d.ID, Recipe: splice.ID.String(), Released: d.Size}}
				case tt.held:
					want = []reassemble.Event{reassemble.Disproven{ID: d.ID, Recipe: splice.ID.String()}}
				}
				for i := range settled {
					if dp, ok := settled[i].(reassemble.Disproven); ok {
						if dp.Err == nil {
							t.Error("disproven, no reason given")
						}
						dp.Err = nil // which varies by what disproved it
						settled[i] = dp
					}
				}
				if !slices.Equal(settled, want) {
					t.Errorf("settled %+v, want %+v", settled, want)
				}
				var trashed []string
				if err := st.Trash(ctx, func(x reassemble.Trashed) error {
					if x.Object == d.ID {
						trashed = append(trashed, string(x.Kind)+" "+string(x.Why))
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				var wantTrashed []string
				switch {
				case tt.held && !tt.stored:
					wantTrashed = []string{"recipe disproven"}
				case tt.had:
					wantTrashed = []string{"blob decomposed"}
				}
				if !slices.Equal(trashed, wantTrashed) {
					t.Errorf("in trash: %q, want %q", trashed, wantTrashed)
				}
				for _, ns := range []string{"provisional", "proven-groups " + d.ID.String(), "kept-for-proof " + d.ID.String()} {
					if notes, _ := st.Note(ns); len(notes) != 0 {
						t.Errorf("%s notes left: %v", ns, notes)
					}
				}
			})
		}
	}
}

// spoil has st hold obj as d with its byte at changed.
func spoil(t *testing.T, st reassemble.Store, d reassemble.Digests, obj []byte, at int) {
	t.Helper()
	bad := bytes.Clone(obj)
	bad[at] ^= 1
	f, err := st.CreateBlobTemp()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(bad); err != nil {
		t.Fatal(err)
	}
	if err := st.AdoptBlob(f, d); err != nil {
		t.Fatal(err)
	}
}

// With both the recipe wrong and the bytes kept for it changed, neither is dropped, and no
// read passes for the object.
func TestProvisionalBothWrong(t *testing.T) {
	obj := append([]byte("OBJ "), bytes.Repeat([]byte("0123456789abcdef"), 40<<10)...) // three groups
	wrong := bytes.Clone(obj)
	wrong[0], wrong[len(wrong)-1] = 'o', 'x'
	for _, by := range []struct {
		name string
		read func(*reassemble.Archive, reassemble.Hash) error
	}{
		{"build", func(a *reassemble.Archive, h reassemble.Hash) error {
			return a.Build(context.Background(), h, io.Discard)
		}},
		{"verify", func(a *reassemble.Archive, h reassemble.Hash) error {
			_, err := a.Verify(context.Background(), h, false)
			return err
		}},
		{"range", func(a *reassemble.Archive, h reassemble.Hash) error {
			r, err := a.OpenRange(context.Background(), h, 512<<10, 128<<10)
			if err != nil {
				return err
			}
			defer r.Close()
			_, err = io.Copy(io.Discard, r)
			return err
		}},
	} {
		t.Run(by.name, func(t *testing.T) {
			reg := reassemble.NewRegistry()
			reg.RegisterOp(splice.Op{})
			if err := reg.RegisterAnalyzer(proposeAna{func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
				held := emit.HoldForProof(o.Size())
				head, err := emit.Data([]byte("OBJ "))
				if err != nil {
					return nil, err
				}
				in, err := emit.Child(bytes.NewReader(wrong), reassemble.Hint{})
				if err != nil {
					return nil, err
				}
				return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: []splice.Segment{{0, 0, 4}, {1, 4, int64(len(obj)) - 4}}},
					Inputs: []reassemble.InputSpec{head, in}, Provisional: held}, nil
			}}, 0); err != nil {
				t.Fatal(err)
			}
			st := memstore.New()
			a := newArchive(t, st, reg, reassemble.WithLog(t.Logf), reassemble.WithProofHold(1<<20), reassemble.WithIngestProofs(false))
			d, err := a.Ingest(context.Background(), bytes.NewReader(obj), reassemble.Hint{})
			if err != nil {
				t.Fatal(err)
			}
			spoil(t, st, d, obj, len(obj)-20)
			if err := by.read(a, d.ID); err == nil {
				t.Error("read, though neither gives the object")
			}
			rs, err := st.Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.BlobSize(d.ID); err != nil || len(rs) != 1 {
				t.Errorf("%d recipes, blob: %v; want both kept", len(rs), err)
			}
		})
	}
}

// The proof pass of a later process settles notes left behind: one whose recipe an ingest cut
// short never stored is dropped; one whose kept bytes went with a twin's proof (before
// holdSource and settle took the object's lock) is proven by a build checked against its
// identity hash, so the object builds again.
func TestProvisionalNoteAlone(t *testing.T) {
	obj := slices.Concat([]byte("OBJ head"), bytes.Repeat([]byte("a"), 3000))
	ana := proposeAna{func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
		if !emit.HoldForProof(o.Size()) {
			return nil, errors.New("no hold")
		}
		h, _ := emit.Data([]byte("OBJ head"))
		in, err := emit.Child(io.NewSectionReader(o, 8, 3000), reassemble.Hint{})
		if err != nil {
			return nil, err
		}
		return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: []splice.Segment{{0, 0, 8}, {1, 0, 3000}}}, Inputs: []reassemble.InputSpec{h, in}, Provisional: true}, nil
	}}
	for _, tt := range []struct {
		name  string
		leave func(t *testing.T, st reassemble.Store, reg *reassemble.Registry) (h reassemble.Hash, builds bool)
	}{
		{"no recipe", func(t *testing.T, st reassemble.Store, _ *reassemble.Registry) (reassemble.Hash, bool) {
			h := reassemble.HashBLAKE3.Sum([]byte("x"))
			if err := st.AddNote("provisional", []string{h.String() + " " + h.String()}); err != nil {
				t.Fatal(err)
			}
			return h, false
		}},
		{"recipe, bytes gone", func(t *testing.T, st reassemble.Store, reg *reassemble.Registry) (reassemble.Hash, bool) {
			arc := reassemble.New(st, reg, reassemble.WithProofHold(1<<20), reassemble.WithIngestProofs(false))
			defer arc.Close()
			d, err := arc.Ingest(context.Background(), bytes.NewReader(obj), reassemble.Hint{})
			if err != nil {
				t.Fatal(err)
			}
			if err := st.TrashBlob(d.ID, "test"); err != nil {
				t.Fatal(err)
			}
			return d.ID, true
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			reg := reassemble.NewRegistry()
			reg.RegisterOp(splice.Op{})
			if err := reg.RegisterAnalyzer(ana, 0); err != nil {
				t.Fatal(err)
			}
			st := memstore.New()
			h, builds := tt.leave(t, st, reg)
			arc := newArchive(t, st, reg)
			if _, err := arc.Prove(ctx); err != nil {
				t.Fatal(err)
			}
			if notes, _ := st.Note("provisional"); len(notes) != 0 {
				t.Errorf("notes left: %v", notes)
			}
			if !builds {
				return
			}
			var got bytes.Buffer
			if err := arc.Build(ctx, h, &got); err != nil || !bytes.Equal(got.Bytes(), obj) {
				t.Errorf("build after the proof: %v", err)
			}
		})
	}
}

// namedAna is proposeAna under another name and magic, for a second analyzer in a registry.
type namedAna struct {
	proposeAna
	name, magic string
}

func (n namedAna) ID() reassemble.OpID { return reassemble.OpID{Name: n.name, Version: 1} }
func (n namedAna) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte(n.magic))
}

// An op's reads of a provisional input prove the groups they build through its recipe once
// they cover a whole one; smaller reads take the bytes kept. A read that finds the recipe
// wrong serves those bytes instead, so the reader still gets the object.
func TestProvisionalInput(t *testing.T) {
	const group = 256 << 10
	a, b := bytes.Repeat([]byte("a"), 300<<10), bytes.Repeat([]byte("b"), 300<<10)
	child := slices.Concat([]byte("CHD head"), a, b) // three groups
	parent := slices.Concat([]byte("PAR head"), child, []byte("PAR tail"))
	for _, tt := range []struct {
		name    string
		tail    []byte     // the child's recipe's last member
		ranges  [][2]int64 // of the child, read through the parent, in turn
		settled bool       // the recipe settled by the reads
		stored  bool       // the recipe left, if settled
	}{
		{"a small read proves nothing", b, [][2]int64{{10, 100}}, false, true},
		{"a whole group, then the rest", b, [][2]int64{{0, group}, {group, int64(len(child)) - group}}, true, true},
		{"all at once", b, [][2]int64{{0, int64(len(child))}}, true, true},
		{"wrong at its end", slices.Concat(b[:len(b)-1], []byte("c")), [][2]int64{{0, int64(len(child))}}, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			reg := reassemble.NewRegistry()
			reg.RegisterOp(splice.Op{})
			childAna := namedAna{proposeAna{func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
				if !emit.HoldForProof(o.Size()) {
					t.Error("no hold for the child")
				}
				h, _ := emit.Data([]byte("CHD head"))
				ia, err := emit.Child(bytes.NewReader(a), reassemble.Hint{})
				if err != nil {
					return nil, err
				}
				ib, err := emit.Child(bytes.NewReader(tt.tail), reassemble.Hint{})
				if err != nil {
					return nil, err
				}
				return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: []splice.Segment{{0, 0, 8}, {1, 0, int64(len(a))}, {2, 0, int64(len(b))}}},
					Inputs: []reassemble.InputSpec{h, ia, ib}, Provisional: true}, nil
			}}, "child", "CHD"}
			parentAna := namedAna{proposeAna{func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
				h, _ := emit.Data([]byte("PAR head"))
				c, err := emit.Child(io.NewSectionReader(o, 8, int64(len(child))), reassemble.Hint{})
				if err != nil {
					return nil, err
				}
				tl, _ := emit.Data([]byte("PAR tail"))
				return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: []splice.Segment{{0, 0, 8}, {1, 0, int64(len(child))}, {2, 0, 8}}},
					Inputs: []reassemble.InputSpec{h, c, tl}}, nil
			}}, "parent", "PAR"}
			for _, an := range []reassemble.Analyzer{childAna, parentAna} {
				if err := reg.RegisterAnalyzer(an, 0); err != nil {
					t.Fatal(err)
				}
			}
			st := memstore.New()
			arc := newArchive(t, st, reg, reassemble.WithLog(t.Logf), reassemble.WithIngestProofs(false))
			d, err := arc.Ingest(ctx, bytes.NewReader(parent), reassemble.Hint{})
			if err != nil {
				t.Fatal(err)
			}
			c := reassemble.HashBLAKE3.Sum(child)
			for i, rg := range tt.ranges {
				r, err := arc.OpenRange(ctx, d.ID, 8+rg[0], rg[1])
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(r)
				r.Close()
				if want := parent[8+rg[0] : 8+rg[0]+rg[1]]; err != nil || !bytes.Equal(got, want) {
					t.Fatalf("range %d: %d bytes, %v", i, len(got), err)
				}
				if pending, _ := st.Note("provisional"); i < len(tt.ranges)-1 && len(pending) == 0 {
					t.Errorf("settled by range %d of %d", i+1, len(tt.ranges))
				}
			}
			provisional, _ := st.Note("provisional")
			_, blobErr := st.BlobSize(c)
			rs, _ := st.Recipes(c)
			settled := len(provisional) == 0
			if settled != tt.settled {
				t.Errorf("settled %v, want %v", settled, tt.settled)
			}
			if settled && (len(rs) == 1) != tt.stored {
				t.Errorf("%d recipes, want stored %v", len(rs), tt.stored)
			}
			if settled && (blobErr == nil) == tt.stored {
				t.Errorf("bytes kept %v, want %v", blobErr == nil, !tt.stored)
			}
		})
	}
}

// lateTwin stores an object's bytes a second and a third time only once a proof of it has
// settled, or cannot while they are being stored.
type lateTwin struct {
	reassemble.Store
	of     reassemble.Hash
	stored atomic.Int32
	proven chan struct{}
}

func (s *lateTwin) AdoptBlob(f reassemble.TempFile, d reassemble.Digests) error {
	if d.ID == s.of {
		if n := s.stored.Add(1); n == 2 || n == 3 {
			select {
			case <-s.proven:
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	return s.Store.AdoptBlob(f, d)
}

// TestProvisionalTwins ingests a container of identical children, each proposed provisional,
// with ingest's proofs running alongside: a twin stored while another's proof settles must
// not leave a note whose bytes the proof deleted, nor a second provisional recipe, nor bring
// back the bytes with nothing left to release them.
func TestProvisionalTwins(t *testing.T) {
	const twins = 64
	child := slices.Concat([]byte("CHD head"), bytes.Repeat([]byte("a"), 3000), bytes.Repeat([]byte("b"), 3000))
	parent := slices.Concat([]byte("PAR head"), bytes.Repeat(child, twins))
	var n atomic.Int64
	childAna := namedAna{proposeAna{func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
		if !emit.HoldForProof(o.Size()) {
			return nil, errors.New("no hold")
		}
		h, _ := emit.Data([]byte("CHD head"))
		ia, err := emit.Child(io.NewSectionReader(o, 8, 3000), reassemble.Hint{})
		if err != nil {
			return nil, err
		}
		ib, err := emit.Child(io.NewSectionReader(o, 3008, 3000), reassemble.Hint{})
		if err != nil {
			return nil, err
		}
		// Twins' recipes differ, as two analyses of one stream may: the head cut in two or not.
		segs := []splice.Segment{{0, 0, 8}, {1, 0, 3000}, {2, 0, 3000}}
		if n.Add(1)%2 == 0 {
			segs = []splice.Segment{{0, 0, 4}, {0, 4, 4}, {1, 0, 3000}, {2, 0, 3000}}
		}
		return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: segs}, Inputs: []reassemble.InputSpec{h, ia, ib}, Provisional: true}, nil
	}}, "child", "CHD"}
	parentAna := namedAna{proposeAna{func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
		h, _ := emit.Data([]byte("PAR head"))
		ins := []reassemble.InputSpec{h}
		segs := []splice.Segment{{0, 0, 8}}
		waits := make([]func() (reassemble.InputSpec, error), twins)
		for i := range twins {
			waits[i] = emit.ChildAsync(io.NewSectionReader(o, 8+int64(i*len(child)), int64(len(child))), reassemble.Hint{Path: fmt.Sprint(i)})
		}
		for i, w := range waits {
			in, err := w()
			if err != nil {
				return nil, err
			}
			ins = append(ins, in)
			segs = append(segs, splice.Segment{int64(i + 1), 0, int64(len(child))})
		}
		return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: segs}, Inputs: ins}, nil
	}}, "parent", "PAR"}
	for round := range 20 {
		ctx := context.Background()
		reg := reassemble.NewRegistry()
		reg.RegisterOp(splice.Op{})
		for _, an := range []reassemble.Analyzer{childAna, parentAna} {
			if err := reg.RegisterAnalyzer(an, 0); err != nil {
				t.Fatal(err)
			}
		}
		mem := memstore.New()
		st := &lateTwin{Store: mem, of: reassemble.DefaultHash.Sum(child), proven: make(chan struct{}, twins)}
		var mu sync.Mutex
		prov, plain := map[reassemble.Hash]bool{}, map[reassemble.Hash]bool{}
		arc := reassemble.New(st, reg, reassemble.WithProofHold(1<<30), reassemble.WithIngestProofs(true), reassemble.WithConcurrency(16),
			reassemble.WithObserver(func(e reassemble.Event) {
				if _, ok := e.(reassemble.Proven); ok {
					st.proven <- struct{}{}
				}
				if se, ok := e.(reassemble.Stored); ok {
					mu.Lock()
					prov[se.ID] = prov[se.ID] || se.Provisional
					plain[se.ID] = plain[se.ID] || se.Recipe == "" && !se.Existing
					mu.Unlock()
				}
			}))
		d, err := arc.Ingest(ctx, bytes.NewReader(parent), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		for h := range prov {
			if prov[h] && plain[h] {
				t.Errorf("round %d: %s observed stored provisional, and as a plain blob", round, h)
			}
		}
		if _, err := arc.Prove(ctx); err != nil {
			t.Fatal(err)
		}
		for h := range prov {
			if _, err := st.BlobSize(h); prov[h] && !errors.Is(err, reassemble.ErrNotFound) {
				t.Errorf("round %d: %s is proven, and its bytes still kept (%v)", round, h, err)
			}
		}
		arc.Close()
		fresh := reassemble.New(st, reg)
		var got bytes.Buffer
		err = fresh.Build(ctx, d.ID, &got)
		fresh.Close()
		if err != nil || !bytes.Equal(got.Bytes(), parent) {
			t.Fatalf("round %d: build: %v", round, err)
		}
		if notes, _ := st.Note("provisional"); len(notes) != 0 {
			t.Fatalf("round %d: provisional notes left: %v", round, notes)
		}
	}
}

// TestProvisionalProvenLate proves an object's provisional recipe: its bytes go, unless what
// the recipe reads has come to be built from the object since the proof was planned.
func TestProvisionalProvenLate(t *testing.T) {
	a, b := []byte("OBJ"+strings.Repeat("a", 300<<10)), bytes.Repeat([]byte("b"), 300<<10)
	obj := slices.Concat(a, b)
	for _, turned := range []bool{false, true} {
		reg := reassemble.NewRegistry()
		reg.RegisterOp(splice.Op{})
		if err := reg.RegisterAnalyzer(proposeAna{func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			if o.Size() != int64(len(obj)) {
				return nil, errors.New("a member")
			}
			if !emit.HoldForProof(o.Size()) {
				t.Error("no hold")
			}
			ia, err := emit.Child(bytes.NewReader(a), reassemble.Hint{})
			if err != nil {
				return nil, err
			}
			ib, err := emit.Child(bytes.NewReader(b), reassemble.Hint{})
			return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: []splice.Segment{{0, 0, int64(len(a))}, {1, 0, int64(len(b))}}},
				Inputs: []reassemble.InputSpec{ia, ib}, Provisional: true}, err
		}}, 0); err != nil {
			t.Fatal(err)
		}
		st := memstore.New()
		arc := newArchive(t, st, reg, reassemble.WithLog(t.Logf), reassemble.WithIngestProofs(false))
		ctx := context.Background()
		d, err := arc.Ingest(ctx, bytes.NewReader(obj), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		rs, _ := st.Recipes(d.ID)
		if len(rs) != 1 {
			t.Fatalf("%d recipes, want one provisional", len(rs))
		}
		if turned { // as pack makes a member a delta of the object it is in
			p, _ := json.Marshal(splice.Params{Segments: []splice.Segment{{0, int64(len(a)), int64(len(b))}}})
			if err := st.TrashBlob(putRecipe(t, st, splice.ID, b, p, reassemble.RefTo(d.ID, d.Size)), "test"); err != nil {
				t.Fatal(err)
			}
		}
		if err := arc.SettleProven(rs[0]); err != nil {
			t.Fatal(err)
		}
		if _, err := st.BlobSize(d.ID); (err == nil) != turned {
			t.Errorf("turned %v: bytes kept %v", turned, err == nil)
		}
		if notes, _ := st.Note("provisional"); len(notes) != 0 {
			t.Errorf("turned %v: still provisional", turned)
		}
		for _, h := range []reassemble.Hash{d.ID, reassemble.HashBLAKE3.Sum(b)} {
			if _, err := arc.Verify(ctx, h, false); err != nil {
				t.Errorf("turned %v: %v", turned, err)
			}
		}
	}
}

// TestProvisionalOfAnother has one archive of a store read the provisional notes, and another
// store or prove a provisional recipe after: the first goes by what the store says now.
func TestProvisionalOfAnother(t *testing.T) {
	obj := bytes.Repeat([]byte("OBJ "), 100<<10)
	fs, err := fsstore.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fs.Close() })
	for _, tt := range []struct {
		name  string
		st    reassemble.Store
		late  bool // the recipe is stored after the reader read the notes; else proven after
		wrong bool // it builds something else
		want  reassemble.ProveReport
	}{
		{"proven after, fsstore", fs, false, false, reassemble.ProveReport{Proven: 1}},
		{"proven after, memstore", memstore.New(), false, false, reassemble.ProveReport{Proven: 1}},
		{"stored after, fsstore", nil, true, false, reassemble.ProveReport{Proven: 1, Released: 409600}},
		{"stored after, memstore", memstore.New(), true, false, reassemble.ProveReport{Proven: 1, Released: 409600}},
		{"stored after and wrong", memstore.New(), true, true, reassemble.ProveReport{Disproven: 1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.st == nil {
				st, err := fsstore.Init(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { st.Close() })
				tt.st = st
			}
			reg := reassemble.NewRegistry()
			reg.RegisterOp(splice.Op{})
			if err := reg.RegisterAnalyzer(proposeAna{func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
				if o.Size() != int64(len(obj)) || !emit.HoldForProof(o.Size()) {
					return nil, errors.New("not it")
				}
				half := slices.Clone(obj[:len(obj)/2])
				if tt.wrong {
					half[9]++
				}
				in, err := emit.Child(bytes.NewReader(half), reassemble.Hint{})
				n := int64(len(half))
				return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: []splice.Segment{{0, 0, n}, {0, 0, n}}},
					Inputs: []reassemble.InputSpec{in}, Provisional: true}, err
			}}, 0); err != nil {
				t.Fatal(err)
			}
			reader := newArchive(t, tt.st, reg)
			load := func() {
				if _, err := reader.Stats(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if tt.late {
				load()
			}
			writer := newArchive(t, tt.st, reg, reassemble.WithIngestProofs(false))
			d, err := writer.Ingest(ctx, bytes.NewReader(obj), reassemble.Hint{})
			if err != nil {
				t.Fatal(err)
			}
			if notes, _ := tt.st.Note("provisional"); len(notes) != 1 {
				t.Fatalf("notes %v, want one", notes)
			}
			if tt.late {
				if freed, err := reader.FreeBlob(d.ID); freed || err != nil {
					t.Errorf("freed the bytes on an unproven recipe: %v, %v", freed, err)
				}
			} else {
				load()
				if rep, err := writer.Prove(ctx); err != nil || rep.Proven != 1 {
					t.Fatalf("writer's Prove: %+v, %v", rep, err)
				}
				if rep, err := reader.Unbuildable(ctx); err != nil || len(rep.Objects) != 0 {
					t.Errorf("unbuildable: %+v, %v", rep, err)
				}
			}
			rep, err := reader.Prove(ctx)
			if rep.Elapsed = 0; err != nil || rep != tt.want {
				t.Errorf("Prove: %+v, %v; want %+v", rep, err, tt.want)
			}
			var got bytes.Buffer
			if err := reader.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), obj) {
				t.Errorf("built %d bytes, %v", got.Len(), err)
			}
			if s, err := reader.Stats(ctx); err != nil || s.Provisional != 0 || s.ProvisionalHeld != 0 {
				t.Errorf("stats: %d provisional, %d bytes held, %v", s.Provisional, s.ProvisionalHeld, err)
			}
		})
	}
}

// TestProvisionalPair has two processes ingest an object at once, each storing a provisional
// recipe of its own: each recipe is proven by its own builds, against the bytes kept.
func TestProvisionalPair(t *testing.T) {
	obj := bytes.Repeat([]byte("OBJ "), 100<<10) // two range table groups
	id := reassemble.HashBLAKE3.Sum(obj)
	parts := func(cut int, wrong bool) [][]byte { // wrong in the second group
		tail := slices.Clone(obj[cut:])
		if wrong {
			tail[len(tail)-1]++
		}
		return [][]byte{obj[:cut], tail}
	}
	params := func(ps [][]byte) splice.Params {
		return splice.Params{Segments: []splice.Segment{{0, 0, int64(len(ps[0]))}, {1, 0, int64(len(ps[1]))}}}
	}
	recipeID := func(ps [][]byte) reassemble.Hash {
		p, _ := json.Marshal(params(ps))
		r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.Target{ID: id, Size: int64(len(obj))}, Op: splice.ID.String(), Params: p}
		for _, b := range ps {
			r.Inputs = append(r.Inputs, reassemble.RefTo(reassemble.HashBLAKE3.Sum(b), int64(len(b))))
		}
		h, err := r.ID()
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	for _, tt := range []struct {
		name   string
		wrong  [2]bool
		ranges bool // the first's second group is proven before the second is stored
		builds bool // from recipes alone, once all are settled
	}{
		{"both right", [2]bool{false, false}, false, true},
		{"second wrong", [2]bool{false, true}, false, true},
		{"both wrong", [2]bool{true, true}, false, false},
		{"both right, by ranges", [2]bool{false, false}, true, true},
		{"second wrong, by ranges", [2]bool{false, true}, true, true},
	} {
		for _, after := range []bool{false, true} { // whether the second's ID, which orders them, is
			t.Run(fmt.Sprint(tt.name, ", listed after ", after), func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				dir := t.TempDir()
				st, err := fsstore.Init(dir)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { st.Close() })
				ps := [2][][]byte{parts(300000, tt.wrong[0])}
				first := recipeID(ps[0])
				for cut := 300001; ; cut++ {
					ps[1] = parts(cut, tt.wrong[1])
					if x := recipeID(ps[1]); (bytes.Compare(x[:], first[:]) > 0) == after {
						break
					}
				}
				var met sync.WaitGroup
				met.Add(2)
				turn := make(chan struct{}) // the second's to store
				open := func(i int) *reassemble.Archive {
					st, err := fsstore.Open(dir)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { st.Close() })
					reg := reassemble.NewRegistry()
					reg.RegisterOp(splice.Op{})
					if err := reg.RegisterAnalyzer(proposeAna{func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
						if o.Size() != int64(len(obj)) || !emit.HoldForProof(o.Size()) {
							return nil, errors.New("not it")
						}
						met.Done()
						met.Wait() // neither finds it stored
						if i == 1 {
							<-turn
						}
						var ins []reassemble.InputSpec
						for _, b := range ps[i] {
							in, err := emit.Child(bytes.NewReader(b), reassemble.Hint{})
							if err != nil {
								return nil, err
							}
							ins = append(ins, in)
						}
						return &reassemble.Proposal{Op: splice.ID, Params: params(ps[i]), Inputs: ins, Provisional: true}, nil
					}}, 0); err != nil {
						t.Fatal(err)
					}
					return newArchive(t, st, reg, reassemble.WithIngestProofs(false))
				}
				as := [2]*reassemble.Archive{open(0), open(1)}
				done := [2]chan error{make(chan error, 1), make(chan error, 1)}
				for i, a := range as {
					go func() {
						_, err := a.Ingest(ctx, bytes.NewReader(obj), reassemble.Hint{})
						done[i] <- err
					}()
				}
				rng := func(a *reassemble.Archive, off, n int64) {
					t.Helper()
					r, err := a.OpenRange(ctx, id, off, n)
					if err != nil {
						t.Fatal(err)
					}
					defer r.Close()
					if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, obj[off:off+n]) {
						t.Errorf("range %d+%d: %d bytes, %v", off, n, len(got), err)
					}
				}
				const group = 256 << 10
				size := int64(len(obj))
				if err := <-done[0]; err != nil {
					t.Fatal(err)
				}
				if tt.ranges {
					rng(as[0], group, size-group)
				}
				close(turn)
				if err := <-done[1]; err != nil {
					t.Fatal(err)
				}
				if notes, _ := st.Note("provisional"); len(notes) != 2 {
					t.Fatalf("provisional notes %v, want two", notes)
				}
				check := func(when string) {
					t.Helper()
					for i, a := range as {
						if got := new(bytes.Buffer); a.Build(ctx, id, got) != nil || !bytes.Equal(got.Bytes(), obj) {
							t.Errorf("%s: archive %d does not build it", when, i)
						}
					}
				}
				if tt.ranges {
					rng(as[1], 0, group) // through the second
					if notes, _ := st.Note("provisional"); len(notes) != 2 {
						t.Errorf("a recipe settled by one group of its two: %v left", notes)
					}
				} else if _, err := as[0].Prove(ctx); err != nil {
					t.Fatal(err)
				}
				// With one still to prove, what is proven does not go for it.
				notes, _ := st.Note("provisional")
				if len(notes) == 1 {
					rs, _ := st.Recipes(id)
					for _, r := range rs {
						x, _ := r.ID()
						if notes[0] == id.String()+" "+x.String() {
							continue
						}
						if _, err := st.BlobSize(id); err != nil {
							t.Errorf("the bytes went with a recipe to prove: %v", err)
							if ok, err := as[0].FreeRecipe(id, x); ok || err != nil {
								t.Errorf("and the proven recipe could: %v", err)
							}
						}
					}
				}
				check("one settled") // each a whole read, which proves one
				for range 2 {
					if _, err := as[1].Prove(ctx); err != nil {
						t.Fatal(err)
					}
				}
				check("all settled")
				want := 0
				for i := range ps {
					if !tt.wrong[i] {
						want++
					}
				}
				rs, _ := st.Recipes(id)
				if len(rs) != want {
					t.Errorf("%d recipes left, want %d", len(rs), want)
				}
				for _, r := range rs {
					x, _ := r.ID()
					if x != first && tt.wrong[1] {
						t.Error("the wrong recipe stands")
					}
				}
				if _, err := st.BlobSize(id); (err != nil) != tt.builds {
					t.Errorf("bytes kept: %v", err == nil)
				}
				for _, ns := range []string{"provisional", "kept-for-proof " + id.String(), "proven-groups " + id.String() + " " + first.String(), "proven-groups " + id.String() + " " + recipeID(ps[1]).String()} {
					if notes, _ := st.Note(ns); len(notes) != 0 {
						t.Errorf("%s notes left: %v", ns, notes)
					}
				}
			})
		}
	}
}

// frontStore counts the objects looked up in a batch, and calls before as each opens.
type frontStore struct {
	*fsstore.Store
	looked int
	before func()
}

func (s *frontStore) BatchScope(fn func(reassemble.Store) error) error {
	if f := s.before; f != nil {
		s.before = nil
		f()
	}
	return s.Store.BatchScope(func(v reassemble.Store) error {
		in := &lookStore{Store: v.(*fsstore.Store)}
		defer func() { s.looked += in.n }()
		return fn(in)
	})
}

// TestProvisionalFreedAhead: what a proven object is built from is read before the write lock
// is taken, and with it only what changed since, or all if that is not known: whatever did,
// its bytes go only if it builds without them.
func TestProvisionalFreedAhead(t *testing.T) {
	body := planNoise(1, 200<<10)
	const cut = 100 << 10
	put := func(t *testing.T, st reassemble.Store, r *reassemble.Recipe) {
		t.Helper()
		if _, err := st.PutRecipe(r); err != nil {
			t.Fatal(err)
		}
	}
	trash := func(t *testing.T, st reassemble.Store, b []byte) {
		t.Helper()
		if err := st.TrashBlob(st.Identity().Digests(b).ID, reassemble.ReasonGC); err != nil {
			t.Fatal(err)
		}
	}
	part := func(t *testing.T, st reassemble.Store, b []byte) reassemble.InputSpec {
		d := putBlob(t, st, b)
		return reassemble.RefTo(d.ID, d.Size)
	}
	fromBody := func(t *testing.T, st reassemble.Store) {
		cutFrom(t, st, body, 0, cut)
		trash(t, st, body[:cut])
	}
	for _, tt := range []struct {
		name  string
		other bool // by another process, whose changes are not known
		do    func(t *testing.T, st reassemble.Store)
		freed bool
		all   bool // read again with the lock
	}{
		{"nothing", false, func(*testing.T, reassemble.Store) {}, true, false},
		{"another object stored", false, func(t *testing.T, st reassemble.Store) { putBlob(t, st, planNoise(2, 100)) }, true, false},
		{"an input by a recipe", false, func(t *testing.T, st reassemble.Store) {
			put(t, st, spliced(t, st, splice.ID, body[:cut], part(t, st, body[:9]), part(t, st, body[9:cut])))
			trash(t, st, body[:cut])
		}, true, true},
		{"an input built from it", false, fromBody, false, true},
		{"an input gone", false, func(t *testing.T, st reassemble.Store) { trash(t, st, body[:cut]) }, false, true},
		{"an input's input gone", false, func(t *testing.T, st reassemble.Store) { trash(t, st, body[cut:cut+9]) }, false, true},
		{"another process's object", true, func(t *testing.T, st reassemble.Store) { putBlob(t, st, planNoise(2, 100)) }, true, true},
		{"an input built from it, by another process", true, fromBody, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			st, err := fsstore.Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			d := putBlob(t, st, body)
			tail := spliced(t, st, splice.ID, body[cut:], part(t, st, body[cut:cut+9]), part(t, st, body[cut+9:]))
			put(t, st, tail)
			r := spliced(t, st, splice.ID, body, part(t, st, body[:cut]), reassemble.RefTo(tail.Target.ID, tail.Target.Size))
			put(t, st, r)
			id, err := r.ID()
			if err != nil {
				t.Fatal(err)
			}
			if err := st.AddNote("provisional", []string{d.ID.String() + " " + id.String()}); err != nil {
				t.Fatal(err)
			}
			by := st
			if tt.other {
				if by, err = fsstore.Open(dir); err != nil {
					t.Fatal(err)
				}
				defer by.Close()
			}
			fs := &frontStore{Store: st}
			a := reassemble.New(fs, planRegistry(t)) // not newArchive: objects are deleted under it
			t.Cleanup(func() { a.Close() })
			fs.before = func() { tt.do(t, by) }
			if err := a.SettleProven(r); err != nil {
				t.Fatal(err)
			}
			if fs.before != nil {
				t.Fatal("settled in no batch")
			}
			if _, err := st.BlobSize(d.ID); (err != nil) != tt.freed {
				t.Errorf("its blob: %v, want freed: %v", err, tt.freed)
			}
			if (fs.looked > 0) != tt.all {
				t.Errorf("%d objects looked up with the write lock, want any: %v", fs.looked, tt.all)
			}
			var got bytes.Buffer
			if err := a.Build(context.Background(), d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), body) {
				t.Errorf("built %d bytes: %v", got.Len(), err)
			}
		})
	}
}
