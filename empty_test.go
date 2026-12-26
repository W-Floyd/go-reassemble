package reassemble_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// TestEmptyFiles has the empty file found as any other is, whichever containers list it, and
// kept until the last of them is gone.
func TestEmptyFiles(t *testing.T) {
	const id = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
	empty, err := reassemble.ParseHash(id)
	if err != nil {
		t.Fatal(err)
	}
	eachPlanStore(t, func(t *testing.T, st reassemble.Store) {
		ctx := t.Context()
		mi, ml := st.(reassemble.MemberIndex), st.(reassemble.MemberLister)
		reg := reassemble.NewRegistry()
		if err := reg.RegisterOp(catOp{}); err != nil {
			t.Fatal(err)
		}
		a := newArchive(t, st, reg)
		later := newArchive(t, st, reg, reassemble.WithClock(func() time.Time { return time.Now().Add(time.Hour) })) // than read pins last
		if err := st.SetOptionalAliasKinds(reassemble.AllAliasKinds()); err != nil {
			t.Fatal(err)
		}
		container := func(name string, paths ...string) reassemble.Hash {
			t.Helper()
			b := putBlob(t, st, []byte(name))
			r := catRecipe(t, st, []byte("H"+name), reassemble.InputSpec{Data: []byte("H")}, reassemble.RefTo(b.ID, b.Size))
			r.Meta = &reassemble.Meta{Analyzer: "test@1", Entries: []reassemble.Entry{{Input: 1, Path: "full"}}}
			rid, err := st.PutRecipe(r)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range paths {
				r.Meta.Empty = append(r.Meta.Empty, reassemble.EmptyFile{Path: p})
			}
			if len(paths) == 0 {
				return r.Target.ID
			}
			if name == "relisted" {
				err = st.(interface {
					ReplaceMeta(target, id reassemble.Hash, m *reassemble.Meta) error
				}).ReplaceMeta(r.Target.ID, rid, r.Meta)
			} else if err = st.TrashRecipe(r.Target.ID, rid, "test"); err == nil {
				_, err = st.PutRecipe(r)
			}
			if err != nil {
				t.Fatal(err)
			}
			return r.Target.ID
		}
		// what the store says of the empty file: whether it has it, and where.
		check := func(when string, has bool, at map[reassemble.Hash][]string) {
			t.Helper()
			for _, d := range []string{"blake3:" + id, "sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709", "md5:d41d8cd98f00b204e9800998ecf8427e@0", "crc32:00000000@0", "git-sha1:e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"} {
				dg, err := reassemble.ParseDigest(d)
				if err != nil {
					t.Fatal(err)
				}
				hs, err := a.Lookup(dg)
				if err != nil || has != (len(hs) == 1 && hs[0] == empty) || !has && len(hs) > 0 {
					t.Errorf("%s: %s is %v, %v, want found: %v", when, d, hs, err, has)
				}
			}
			ps, err := mi.IDsWithPrefix(id[:8], 9)
			if err != nil || (len(ps) == 1) != has {
				t.Errorf("%s: by prefix %v, %v", when, ps, err)
			}
			if has {
				if n, err := a.Size(empty); n != 0 || err != nil {
					t.Errorf("%s: size %d, %v", when, n, err)
				}
				r, err := a.OpenRange(ctx, empty, 0, 5)
				if err != nil {
					t.Fatalf("%s: %v", when, err)
				}
				if b, err := io.ReadAll(r); len(b) != 0 || err != nil {
					t.Errorf("%s: reads %q, %v", when, b, err)
				}
				r.Close()
				if _, err := a.Verify(ctx, empty, true); err != nil {
					t.Errorf("%s: %v", when, err)
				}
			}
			want := map[string]bool{}
			for c, paths := range at {
				l, err := ml.MembersIn(ctx, c, "")
				if err != nil {
					t.Fatal(err)
				}
				files := map[string]reassemble.Hash{}
				for _, m := range l.Entries {
					files[m.Name] = m.File
				}
				if files["full"] != (reassemble.Hash{}) || len(files) != 1+len(paths) {
					t.Errorf("%s: lists %v", when, files)
				}
				for _, p := range paths {
					want[fmt.Sprint(c, p)] = true
					if files[p] != empty {
						t.Errorf("%s: %s listed as %s", when, p, files[p])
					}
				}
			}
			ms, err := mi.MembershipsOf(empty)
			if err != nil || len(ms) != len(want) {
				t.Errorf("%s: in %v, %v, want %d", when, ms, err, len(want))
			}
			for _, m := range ms {
				if !want[fmt.Sprint(m.Container, m.Path)] || m.File != empty || m.Member != (reassemble.Hash{}) {
					t.Errorf("%s: held as %+v", when, m)
				}
			}
			all, err := ml.MembershipsOfAll(ctx, []reassemble.Hash{empty})
			if err != nil || len(all) > 1 || len(all[empty]) != len(want) {
				t.Errorf("%s: all in %v, %v, want %d", when, all, err, len(want))
			}
		}
		full := container("full")
		gc := func(ref string) {
			t.Helper()
			if err := st.SetRef(ref, full); err != nil {
				t.Fatal(err)
			}
			if _, err := later.GC(ctx, reassemble.GCOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		if err := errors.Join(st.SetRetention(0), st.SetRef("full", full)); err != nil {
			t.Fatal(err)
		}
		check("none listed", false, map[reassemble.Hash][]string{full: nil})
		one, two := container("one", "a", "b"), container("relisted", "z")
		for name, h := range map[string]reassemble.Hash{"one": one, "two": two} {
			if err := st.SetRef(name, h); err != nil {
				t.Fatal(err)
			}
		}
		known, err := ml.AliasesOf(ctx, []reassemble.Hash{empty}, reassemble.AllAliasKinds()...)
		if err != nil || len(known[empty].Pending) != 15 {
			t.Errorf("before the pass: %+v, %v, want 15 pending", known, err)
		}
		if _, err := a.Aliases(ctx); err != nil {
			t.Fatal(err)
		}
		if known, err = ml.AliasesOf(ctx, []reassemble.Hash{empty}, reassemble.AllAliasKinds()...); err != nil || len(known[empty].Pending) != 0 || len(known[empty].Aliases) != 15 {
			t.Errorf("after the pass: %+v, %v", known, err)
		}
		check("listed twice", true, map[reassemble.Hash][]string{one: {"a", "b"}, two: {"z"}})
		gc("one")
		check("one gone", true, map[reassemble.Hash][]string{two: {"z"}})
		gc("two")
		check("both gone", false, map[reassemble.Hash][]string{full: nil})
	})
}

// inlineAnalyzer proposes recipes that keep bytes inline as r says.
type inlineAnalyzer struct{ propose func() *reassemble.Proposal }

func (inlineAnalyzer) ID() reassemble.OpID                       { return reassemble.OpID{Name: "inliner", Version: 1} }
func (inlineAnalyzer) Sniff([]byte, int64, reassemble.Hint) bool { return true }
func (x inlineAnalyzer) Analyze(context.Context, reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) {
	return x.propose(), nil
}

// decodeOp is catOp by the name of an op that builds from a decoded file.
type decodeOp struct{ catOp }

func (decodeOp) ID() reassemble.OpID { return reassemble.OpID{Name: "zlib", Version: 9} }

// TestInlineFiles refuses a proposal that keeps a file inline, but not one that keeps bytes
// that are no file.
func TestInlineFiles(t *testing.T) {
	cat := reassemble.OpID{Name: "cat", Version: 1}
	in := []reassemble.InputSpec{{Data: []byte("head ")}, {Data: []byte("tail")}}
	for _, tt := range []struct {
		name string
		p    reassemble.Proposal
		want string // in the log; "": the proposal stands
	}{
		{"no file", reassemble.Proposal{Op: cat, Inputs: in}, ""},
		{"an empty file", reassemble.Proposal{Op: cat, Inputs: in, Empty: []reassemble.EmptyFile{{Path: "e"}}}, ""},
		{"listed", reassemble.Proposal{Op: cat, Inputs: in, Entries: []reassemble.Entry{{Input: 1, Path: "d/f"}}}, `file "d/f" is inline`},
		{"decoded", reassemble.Proposal{Op: decodeOp{}.ID(), Inputs: in}, "what zlib@9 decodes to is inline"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			eachPlanStore(t, func(t *testing.T, st reassemble.Store) {
				reg := reassemble.NewRegistry()
				for _, op := range []reassemble.Op{catOp{}, decodeOp{}} {
					if err := reg.RegisterOp(op); err != nil {
						t.Fatal(err)
					}
				}
				p := tt.p
				p.Params = struct{}{}
				if err := reg.RegisterAnalyzer(inlineAnalyzer{func() *reassemble.Proposal { return &p }}, 1); err != nil {
					t.Fatal(err)
				}
				var log strings.Builder
				a := newArchive(t, st, reg, reassemble.WithLog(func(f string, args ...any) { fmt.Fprintf(&log, f+"\n", args...) }))
				d, err := a.Ingest(t.Context(), strings.NewReader("head tail"), reassemble.Hint{})
				if err != nil {
					t.Fatal(err)
				}
				rs, err := st.Recipes(d.ID)
				if err != nil || (len(rs) == 1) != (tt.want == "") {
					t.Errorf("%d recipes, %v", len(rs), err)
				}
				if tt.want != "" && !strings.Contains(log.String(), tt.want) {
					t.Errorf("the log has no %s:\n%s", tt.want, log.String())
				}
				var b bytes.Buffer
				if err := a.Build(t.Context(), d.ID, &b); err != nil || b.String() != "head tail" {
					t.Errorf("built %q, %v", b.String(), err)
				}
			})
		})
	}
}
