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
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/listtest"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
	"github.com/W-Floyd/go-reassemble/tree"
)

// endOp is the end of its one input.
type endOp struct{}

func (endOp) ID() reassemble.OpID        { return reassemble.OpID{Name: "end", Version: 1} }
func (endOp) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 1 << 30} }
func (endOp) Check(_ json.RawMessage, inputs []int64, size int64) error {
	if len(inputs) != 1 || inputs[0] < size {
		return errors.New("end: one input, no shorter")
	}
	return nil
}
func (endOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	rc, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err == nil {
		_, err = w.Write(b[int64(len(b))-size:])
	}
	return err
}

// TestSuperseded gives a target a recipe by an older version of an analyzer, which misread a
// member, and one by a newer: the newer is listed whichever has the first ID, and
// PruneSuperseded drops the older, with its member, only if the newer can stand alone.
func TestSuperseded(t *testing.T) {
	ctx := context.Background()
	stores := map[string]func(*testing.T) listtest.Store{
		"memstore": func(*testing.T) listtest.Store { return memstore.New() },
		"fsstore": func(t *testing.T) listtest.Store {
			st, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			return st
		},
	}
	type setup func(t *testing.T, st reassemble.Store, now *reassemble.Recipe, right reassemble.Digests)
	var provisional setup = func(t *testing.T, st reassemble.Store, now *reassemble.Recipe, _ reassemble.Digests) {
		id, _ := now.ID()
		if err := st.AddNote("provisional", []string{now.Target.ID.String() + " " + id.String()}); err != nil {
			t.Fatal(err)
		}
	}
	var circular setup = func(t *testing.T, st reassemble.Store, now *reassemble.Recipe, right reassemble.Digests) {
		r := &reassemble.Recipe{Schema: 1, Target: reassemble.TargetOf(right), Op: "end@1", Params: json.RawMessage(`{}`), Inputs: []reassemble.InputSpec{reassemble.RefTo(now.Target.ID, now.Target.Size)}}
		if _, err := st.PutRecipe(r); err != nil {
			t.Fatal(err)
		}
		if err := st.TrashBlob(right.ID, "test"); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name     string
		old, now string // analyzers, or what pack calls its deltas, which name no files
		setup    setup
		either   bool // neither is by a later version: the first ID's is listed
		dropped  int
	}{
		{name: "proven", old: "a@1", now: "a@4", dropped: 1},
		{name: "by number, not text", old: "a@9", now: "a@10", dropped: 1},
		{name: "other analyzers", old: "a@1", now: "b@4", either: true},
		{name: "provisional", old: "a@1", now: "a@4", setup: provisional},
		{name: "its member built from the target", old: "a@1", now: "a@4", setup: circular},
		{name: "a delta", old: "delta", now: "a@4", dropped: 1},
		{name: "a delta in chunks", old: "delta-chunks", now: "a@4", dropped: 1},
		{name: "a delta, provisional", old: "delta", now: "a@4", setup: provisional},
		{name: "a delta, its member built from the target", old: "delta-chunks", now: "a@4", setup: circular},
		{name: "a chunk's delta", old: "delta-chunk", now: "a@4"},
		{name: "a delta, and what is no analyzer's", old: "delta", now: "b"},
	}
	for name, open := range stores {
		for _, tt := range tests {
			for _, oldFirst := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/older first %v", name, tt.name, oldFirst), func(t *testing.T) {
					st := open(t)
					body := []byte("aabb")
					wrong, right := putBlob(t, st, []byte("abb")), putBlob(t, st, []byte("bb"))
					recipe := func(an, head string, m reassemble.Digests) *reassemble.Recipe {
						r := catRecipe(t, st, body, reassemble.InputSpec{Data: []byte(head)}, reassemble.RefTo(m.ID, m.Size))
						r.Meta = &reassemble.Meta{Analyzer: an}
						if !strings.HasPrefix(an, "delta") {
							r.Meta.Entries = []reassemble.Entry{{Input: 1, Path: "d/f"}}
						}
						return r
					}
					old, now := recipe(tt.old, "a", wrong), recipe(tt.now, "aa", right)
					oldID, _ := old.ID()
					for i := 0; ; i++ {
						now.Params = json.RawMessage(fmt.Sprintf(`{"salt":%d}`, i))
						if id, _ := now.ID(); (bytes.Compare(oldID[:], id[:]) < 0) == oldFirst {
							break
						}
					}
					for _, r := range []*reassemble.Recipe{now, old} {
						if _, err := st.PutRecipe(r); err != nil {
							t.Fatal(err)
						}
					}
					h := old.Target.ID
					if err := st.SetRef("c", h); err != nil {
						t.Fatal(err)
					}
					if tt.setup != nil {
						tt.setup(t, st, now, right)
					}
					an, want, not := tt.now, right, wrong
					if tt.either && oldFirst {
						an, want, not = tt.old, wrong, right
					}
					listed := func(when string) {
						t.Helper()
						l, err := st.MembersIn(ctx, h, "d")
						if err != nil || l.Analyzer != an || len(l.Entries) != 1 || l.Entries[0].Member != want.ID {
							t.Errorf("%s: MembersIn: %+v, %v", when, l, err)
						}
						if m, _, err := st.MemberAt(ctx, h, "d/f"); err != nil || m.Member != want.ID {
							t.Errorf("%s: MemberAt: %+v, %v", when, m, err)
						}
						if o, err := st.ObjectInfos(ctx, []reassemble.Hash{h}); err != nil || o[h].Analyzer != an {
							t.Errorf("%s: ObjectInfos: %+v, %v", when, o, err)
						}
						mi := st.(reassemble.MemberIndex)
						var found []reassemble.Hash
						mi.MembersMatching(reassemble.MemberQuery{Sub: "d/f", MaxSize: -1}, func(m reassemble.Membership) bool { found = append(found, m.Member); return true })
						in, _ := mi.MembershipsOf(want.ID)
						notIn, _ := mi.MembershipsOf(not.ID)
						if !slices.Equal(found, []reassemble.Hash{want.ID}) || len(in) != 1 || len(notIn) != 0 {
							t.Errorf("%s: search finds %v, the member in %v, the other's in %v", when, found, in, notIn)
						}
						if fs, ok := st.(*fsstore.Store); ok {
							if files, _, _, err := tree.Walk(reassemble.NewRegistry(), fs, "c", h, io.Discard); err != nil || len(files) != 1 || files["c/d/f"] != want.ID {
								t.Errorf("%s: a tree has %v, %v", when, files, err)
							}
						}
						listtest.Check(t, st)
					}
					listed("both")

					reg := reassemble.NewRegistry()
					if err := errors.Join(reg.RegisterOp(catOp{}), reg.RegisterOp(endOp{})); err != nil {
						t.Fatal(err)
					}
					for _, dry := range []bool{true, false} {
						rep, err := newArchive(t, st, reg, reassemble.WithLog(t.Logf)).GC(ctx, reassemble.GCOptions{PruneSuperseded: true, DryRun: dry})
						if err != nil || rep.Superseded != tt.dropped || rep.Thinned != tt.dropped || rep.Swept != tt.dropped || rep.Pruned != 0 {
							t.Errorf("gc, dry %v: %+v, %v; want %d dropped, and as many members", dry, rep, err, tt.dropped)
						}
					}
					listed("collected")
					if rs, _ := st.Recipes(h); len(rs) != 2-tt.dropped {
						t.Errorf("%d recipes left", len(rs))
					}
					if _, err := st.BlobSize(wrong.ID); (err != nil) != (tt.dropped > 0) {
						t.Errorf("the older's member: %v", err)
					}
					var got bytes.Buffer
					if err := newArchive(t, st, reg).Build(ctx, h, &got); err != nil || !bytes.Equal(got.Bytes(), body) {
						t.Errorf("rebuilt as %q, %v", got.Bytes(), err)
					}
				})
			}
		}
	}
}
