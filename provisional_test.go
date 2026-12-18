package reassemble_test

import (
	"bytes"
	"context"
	"io"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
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
	}{
		{"held, then proven", 1 << 20, propose("OBJ head", b, true, false), true, true, "prove", false},
		{"held, then disproven", 1 << 20, propose("OBJ HEAD", b, true, false), true, false, "prove", true},
		{"held, then proven by verify", 1 << 20, propose("OBJ head", b, true, false), true, true, "verify", false},
		{"held, then disproven by verify", 1 << 20, propose("OBJ HEAD", b, true, false), true, false, "verify", true},
		{"held, then proven by a read", 1 << 20, propose("OBJ head", b, true, false), true, true, "read", false},
		{"held, then disproven by a read", 1 << 20, propose("OBJ HEAD", b, true, false), true, false, "read", true},
		{"held, then disproven at its end", 1 << 20, propose("OBJ head", slices.Concat(b[:len(b)-1], []byte("c")), true, false), true, false, "prove", false},
		{"held, then disproven at its end by verify", 1 << 20, propose("OBJ head", slices.Concat(b[:len(b)-1], []byte("c")), true, false), true, false, "verify", false},
		{"held, then proven by ranges", 1 << 20, propose("OBJ head", b, true, false), true, true, "ranges", false},
		{"held, then disproven by a range", 1 << 20, propose("OBJ head", slices.Concat(b[:len(b)-1], []byte("c")), true, false), true, false, "ranges", false},
		{"held, then disproven partway by a read", 1 << 20, propose("OBJ head", slices.Concat(b[:len(b)-1], []byte("c")), true, false), true, false, "read", false},
		{"no hold: checked at ingest", 0, propose("OBJ head", b, true, false), false, true, "prove", false},
		{"no hold: refused at ingest", 0, propose("OBJ HEAD", b, true, false), false, false, "prove", false},
		{"over the hold: refused at ingest", 100, propose("OBJ HEAD", b, true, false), false, false, "prove", false},
		{"provisional without asking: refused at ingest", 1 << 20, propose("OBJ HEAD", b, false, true), false, false, "prove", false},
	} {
		// The range table's leaves prove themselves in a BLAKE3 store, and are trusted as
		// recorded in a SHA-256 one: ranges prove recipes in both.
		for _, id := range []reassemble.HashAlgo{reassemble.HashBLAKE3, reassemble.HashSHA256} {
			t.Run(string(id)+"/"+tt.name, func(t *testing.T) {
				ctx := context.Background()
				reg := reassemble.NewRegistry()
				reg.RegisterOp(splice.Op{})
				if err := reg.RegisterAnalyzer(proposeAna{tt.propose}, 0); err != nil {
					t.Fatal(err)
				}
				st := memstore.NewWith(id)
				arc := reassemble.New(st, reg, reassemble.WithLog(t.Logf), reassemble.WithProofHold(tt.hold))
				d, err := arc.Ingest(ctx, bytes.NewReader(obj), reassemble.Hint{})
				if err != nil {
					t.Fatal(err)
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
				}
				recipes, blob = state()
				if (recipes == 1) != tt.stored || blob == tt.stored {
					t.Errorf("after the proof: %d recipes, blob %v; want a recipe %v, the bytes %v", recipes, blob, tt.stored, !tt.stored)
				}
				read("after the proof")
				for _, ns := range []string{"provisional", "proven-groups " + d.ID.String()} {
					if notes, _ := st.Note(ns); len(notes) != 0 {
						t.Errorf("%s notes left: %v", ns, notes)
					}
				}
			})
		}
	}
}

// A note an ingest cut short left, its recipe never stored, is dropped by the proof pass.
func TestProvisionalNoteAlone(t *testing.T) {
	st := memstore.New()
	h := reassemble.HashBLAKE3.Sum([]byte("x"))
	if err := st.AddNote("provisional", []string{h.String() + " " + h.String()}); err != nil {
		t.Fatal(err)
	}
	arc := reassemble.New(st, reassemble.NewRegistry())
	if _, err := arc.Prove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if notes, _ := st.Note("provisional"); len(notes) != 0 {
		t.Errorf("notes left: %v", notes)
	}
}
