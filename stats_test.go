package reassemble_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestStats counts a store of each kind holding one of each thing Stats tells apart: fsstore
// counts in a few queries what memstore is asked an object at a time, and both match the
// fixture and a gc dry run. A done context stops it.
func TestStats(t *testing.T) {
	stores := []struct {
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
	}
	want := reassemble.Stats{
		Refs: 3, RefBytes: 9 + 12, // kept, and b twice
		Objects: 9, Blobs: 7, BlobBytes: 8 + 12 + 4 + 3 + 6 + 2 + 9,
		Recipes:   map[string]reassemble.OpStats{"cat@1": {Recipes: 3, Bytes: 9 + 5 + 4}},
		Synthetic: 2, SyntheticBlobs: 1, // s and synR; r was found real
		GC:        reassemble.GCReport{Swept: 5, SweptRecipes: 2, Trashed: 3 + 6 + 2},
		Unpacked:  2, // a and r: b is tried, tiny too small, kept has a recipe
		NoAliases: 6, // all but a and the synthetic two
	}
	var got []reassemble.Stats
	for _, sto := range stores {
		t.Run(sto.name, func(t *testing.T) {
			st := sto.open(t)
			a := putBlob(t, st, []byte("aaaaaaaa"))
			b := putBlob(t, st, []byte("bbbbbbbbbbbb"))
			c := putBlob(t, st, []byte("cccc"))
			s := putBlob(t, st, []byte("sss"))
			r := putBlob(t, st, []byte("rrrrrr"))
			tiny := putBlob(t, st, []byte("xy"))
			keptBlob := putBlob(t, st, []byte("Haaaaaaaa"))
			kept := catRecipe(t, st, []byte("Haaaaaaaa"), reassemble.InputSpec{Data: []byte("H")}, reassemble.RefTo(a.ID, a.Size))
			loose := catRecipe(t, st, []byte("Ucccc"), reassemble.InputSpec{Data: []byte("U")}, reassemble.RefTo(c.ID, c.Size))
			synR := catRecipe(t, st, []byte("Ssss"), reassemble.InputSpec{Data: []byte("S")}, reassemble.RefTo(s.ID, s.Size))
			for _, rc := range []*reassemble.Recipe{kept, loose, synR} {
				if _, err := st.PutRecipe(rc); err != nil {
					t.Fatal(err)
				}
			}
			if err := errors.Join(
				st.SetRef("keep", kept.Target.ID), st.SetRef("blob", b.ID), st.SetRef("again", b.ID),
				st.AddView(reassemble.View{Of: kept.Target.ID, ID: c.ID, Name: "c", By: "test"}), // keeps c
				st.AddAliases(a.ID, a.Size, []reassemble.Alias{{Kind: reassemble.KindMD5, Digest: []byte("a")}}),
				st.AddPath("a", a.ID), st.AddPath("b", b.ID), st.AddPath("tiny", tiny.ID), st.AddPath("kept", keptBlob.ID), st.AddPath("r", r.ID),
				st.AddTried(b.ID, "#delta", []string{""}),
				st.AddNote("reassemble:synthetic", []string{s.ID.String(), r.ID.String(), synR.Target.ID.String()}),
				st.AddNote("reassemble:real", []string{r.ID.String()}),
			); err != nil {
				t.Fatal(err)
			}
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(catOp{}); err != nil {
				t.Fatal(err)
			}
			ar := newArchive(t, st, reg, reassemble.WithDeltaMin(4))
			ctx := context.Background()
			s1, err := ar.Stats(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if gc, err := ar.GC(ctx, reassemble.GCOptions{DryRun: true}); err != nil || gc != s1.GC {
				t.Errorf("gc %+v; a dry run %+v (%v)", s1.GC, gc, err)
			}
			got = append(got, s1)
			if tot, _ := st.Totals(); s1.Stored != tot.Stored && s1.Stored >= 0 {
				t.Errorf("stored %d; totals %d", s1.Stored, tot.Stored)
			}
			s1.Stored, s1.SyntheticStored = 0, 0
			if !reflect.DeepEqual(s1, want) {
				t.Errorf("stats %+v;\nwant %+v", s1, want)
			}
			done, cancel := context.WithCancel(ctx)
			cancel()
			if _, err := ar.Stats(done); !errors.Is(err, context.Canceled) {
				t.Errorf("stats under a done context: %v", err)
			}
		})
	}
	if len(got) == 2 && got[1].SyntheticStored <= 0 {
		t.Errorf("fsstore: synthetic blobs take %d bytes", got[1].SyntheticStored)
	}
}
