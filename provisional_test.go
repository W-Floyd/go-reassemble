package reassemble_test

import (
	"bytes"
	"context"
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
	a, b := bytes.Repeat([]byte("a"), 100), bytes.Repeat([]byte("b"), 68)
	obj := slices.Concat([]byte("OBJ head"), a, b)
	propose := func(head string, ask, provisional bool) func(reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) {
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
			ib, err := emit.Child(bytes.NewReader(b), reassemble.Hint{})
			if err != nil {
				return nil, err
			}
			return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: []splice.Segment{{0, 0, 8}, {1, 0, 100}, {2, 0, 68}}},
				Inputs: []reassemble.InputSpec{h, ia, ib}, Provisional: held || provisional}, nil
		}
	}
	for _, tt := range []struct {
		name    string
		hold    int64 // WithProofHold
		propose func(reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error)
		// held: the recipe stored provisional, bytes kept; stored: a recipe after the proof
		held, stored bool
		verify       bool // proven by Verify, not Prove
	}{
		{"held, then proven", 1 << 20, propose("OBJ head", true, false), true, true, false},
		{"held, then disproven", 1 << 20, propose("OBJ HEAD", true, false), true, false, false},
		{"held, then proven by verify", 1 << 20, propose("OBJ head", true, false), true, true, true},
		{"held, then disproven by verify", 1 << 20, propose("OBJ HEAD", true, false), true, false, true},
		{"no hold: checked at ingest", 0, propose("OBJ head", true, false), false, true, false},
		{"no hold: refused at ingest", 0, propose("OBJ HEAD", true, false), false, false, false},
		{"over the hold: refused at ingest", 100, propose("OBJ HEAD", true, false), false, false, false},
		{"provisional without asking: refused at ingest", 1 << 20, propose("OBJ HEAD", false, true), false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			reg := reassemble.NewRegistry()
			reg.RegisterOp(splice.Op{})
			if err := reg.RegisterAnalyzer(proposeAna{tt.propose}, 0); err != nil {
				t.Fatal(err)
			}
			st := memstore.New()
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
			read("after ingest")
			if tt.verify {
				// Verified through the recipe, even when it is disproven on the way.
				if _, err := arc.Verify(ctx, d.ID, false); err != nil {
					t.Errorf("verify: %v", err)
				}
			} else {
				rep, err := arc.Prove(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if want := tt.held && tt.stored; rep.Proven != map[bool]int{true: 1}[want] {
					t.Errorf("proven %d, want %v", rep.Proven, want)
				}
				if want := tt.held && !tt.stored; rep.Disproven != map[bool]int{true: 1}[want] {
					t.Errorf("disproven %d, want %v", rep.Disproven, want)
				}
			}
			recipes, blob = state()
			if (recipes == 1) != tt.stored || blob == tt.stored {
				t.Errorf("after the proof: %d recipes, blob %v; want a recipe %v, the bytes %v", recipes, blob, tt.stored, !tt.stored)
			}
			read("after the proof")
			if notes, _ := st.Note("provisional"); len(notes) != 0 {
				t.Errorf("notes left: %v", notes)
			}
		})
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
