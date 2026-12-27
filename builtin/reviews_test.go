package builtin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// slicer gives the n-th 100 bytes of an object that starts "SLICES" as a view, for each
// name=n of gives, then ends as end says.
type slicer struct {
	name    string
	version int
	gives   string
	bare    bool // no decode op
	end     func() error
	calls   *int
}

func (s slicer) ID() reassemble.OpID { return reassemble.OpID{Name: s.name, Version: s.version} }
func (s slicer) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("SLICES"))
}
func (s slicer) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	if s.calls != nil {
		*s.calls++
	}
	for _, g := range strings.Fields(s.gives) {
		name, at, _ := strings.Cut(g, "=")
		off := int64(at[0]-'0') * 100
		var err error
		if s.bare {
			b := make([]byte, 100)
			if _, err := obj.ReadAt(b, off); err != nil {
				return nil, err
			}
			_, err = emit.View(bytes.NewReader(b), reassemble.Hint{Path: name}, reassemble.OpID{}, nil)
		} else {
			_, err = emit.View(nil, reassemble.Hint{Path: name}, splice.ID, splice.Params{Segments: []splice.Segment{{0, off, 100}}})
		}
		if err != nil {
			return nil, err
		}
	}
	if s.end != nil {
		return nil, s.end()
	}
	return nil, nil
}

// tarSlicer is slicer for a Viewer: tar decomposes the object, and its views come after.
type tarSlicer struct {
	viewedTar
	version int
	name    string
	err     error
}

func (s tarSlicer) ID() reassemble.OpID {
	return reassemble.OpID{Name: "tarslicer", Version: s.version}
}

// Relists declares no version, as tar's own does, one whose recipe only lists more.
func (tarSlicer) Relists() (from, to int) { return 0, 0 }
func (s tarSlicer) Views(_ context.Context, _ reassemble.Object, emit reassemble.Emitter) error {
	_, err := emit.View(nil, reassemble.Hint{Path: s.name}, splice.ID, splice.Params{Segments: []splice.Segment{{0, 0, 100}}})
	return errors.Join(err, s.err)
}

// consulting is slicer as a Consulter: once another it consults is registered, it gives only
// more.
type consulting struct {
	slicer
	others []reassemble.Analyzer
	more   string
}

func (c consulting) Fingerprint() string               { return "f" }
func (c consulting) Consulted() []reassemble.Analyzer  { return c.others }
func (c consulting) Consults(string) bool              { return true }
func (c consulting) FormerFingerprint([]string) string { return "former" }
func (c consulting) Since([]string) (reassemble.Analyzer, bool) {
	c.gives = c.more
	return c, true
}

// TestViewsReplaced checks what of an object's views is left when a newer version of the
// analyzer that gave them runs on it.
func TestViewsReplaced(t *testing.T) {
	x := append([]byte("SLICES"), rnd(120, 994)...)
	y := slices.Concat(x[:900], rnd(121, 100)) // its slices are x's, but the last
	archive := makeTar([]file{{"a", rnd(122, 3000)}})
	one := slicer{name: "slicer", version: 1, gives: "a=1 b=2"}
	errPart := errors.New("cut off")
	tests := []struct {
		name   string
		data   []byte
		first  []reassemble.Analyzer
		then   []reassemble.Analyzer
		cancel bool     // then's slicer cancels the rescan
		want   []string // "name slice by" of data
		gone   int      // the slice whose object gc takes, if not 0
	}{
		{name: "renamed", data: x, first: []reassemble.Analyzer{one},
			then: []reassemble.Analyzer{slicer{name: "slicer", version: 2, gives: "m.a=1 m.b=2"}},
			want: []string{"m.a 1 slicer@2", "m.b 2 slicer@2"}},
		{name: "renamed, bytes kept", data: x, first: []reassemble.Analyzer{slicer{name: "slicer", version: 1, gives: "a=1", bare: true}},
			then: []reassemble.Analyzer{slicer{name: "slicer", version: 2, gives: "m.a=1", bare: true}},
			want: []string{"m.a 1 slicer@2"}},
		{name: "one no longer given", data: x, first: []reassemble.Analyzer{one},
			then: []reassemble.Analyzer{slicer{name: "slicer", version: 2, gives: "a=1"}},
			want: []string{"a 1 slicer@2"}, gone: 2},
		{name: "none given", data: x, first: []reassemble.Analyzer{slicer{name: "slicer", version: 1, gives: "b=2"}},
			then: []reassemble.Analyzer{slicer{name: "slicer", version: 2}}, gone: 2},
		{name: "two versions on", data: x, first: []reassemble.Analyzer{one},
			then: []reassemble.Analyzer{slicer{name: "slicer", version: 12, gives: "a=1 c=3"}},
			want: []string{"a 1 slicer@12", "c 3 slicer@12"}, gone: 2},
		{name: "fails partway", data: x, first: []reassemble.Analyzer{one},
			then: []reassemble.Analyzer{slicer{name: "slicer", version: 2, gives: "m.a=1", end: func() error { return errPart }}},
			want: []string{"a 1 slicer@1", "b 2 slicer@1"}},
		{name: "cancelled partway", data: x, first: []reassemble.Analyzer{one}, cancel: true,
			then: []reassemble.Analyzer{slicer{name: "slicer", version: 2, gives: "m.a=1"}},
			want: []string{"a 1 slicer@1", "b 2 slicer@1"}},
		{name: "another's", data: x,
			first: []reassemble.Analyzer{one, slicer{name: "slicer2", version: 1, gives: "a=1 b=2"}, slicer{name: "slice", version: 1, gives: "a=1"}},
			then:  []reassemble.Analyzer{slicer{name: "slicer", version: 2, gives: "m.a=1"}, slicer{name: "slicer2", version: 1}, slicer{name: "slice", version: 1}},
			want:  []string{"a 1 slice@1", "a 1 slicer2@1", "b 2 slicer2@1", "m.a 1 slicer@2"}},
		{name: "looking only for more", data: x, first: []reassemble.Analyzer{consulting{slicer: one}},
			then: []reassemble.Analyzer{consulting{one, []reassemble.Analyzer{slicer{name: "other", version: 1}}, "c=3"}},
			want: []string{"a 1 slicer@1", "b 2 slicer@1", "c 3 slicer@1"}},
		{name: "of a container", data: archive, first: []reassemble.Analyzer{tarSlicer{version: 1, name: "head"}},
			then: []reassemble.Analyzer{tarSlicer{version: 2, name: "m.head"}},
			want: []string{"m.head 0 tarslicer@2"}},
		{name: "of a container, fails partway", data: archive, first: []reassemble.Analyzer{tarSlicer{version: 1, name: "head"}},
			then: []reassemble.Analyzer{tarSlicer{version: 2, name: "m.head", err: errPart}},
			want: []string{"head 0 tarslicer@1"}},
	}
	for _, tt := range tests {
		for _, disk := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, on disk %v", tt.name, disk), func(t *testing.T) {
				var st reassemble.Store = memstore.New()
				if disk {
					fst, err := fsstore.Init(t.TempDir())
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { fst.Close() })
					st = fst
				}
				with := func(ans []reassemble.Analyzer) *reassemble.Archive {
					reg := reassemble.NewRegistry()
					for _, op := range Ops() {
						reg.RegisterOp(op)
					}
					for i, an := range ans {
						if err := reg.RegisterAnalyzer(an, 10-i); err != nil {
							t.Fatal(err)
						}
					}
					return newArchive(t, st, reg, reassemble.WithLog(t.Logf))
				}
				check := func(when string, a *reassemble.Archive) {
					t.Helper()
					vs, err := a.Views(ref(tt.data).Ref.ID)
					if err != nil {
						t.Fatal(err)
					}
					var got []string
					for _, v := range vs {
						n := 0
						for n < 9 && ref(tt.data[n*100:][:100]).Ref.ID != v.ID {
							n++
						}
						got = append(got, fmt.Sprintf("%s %d %s", v.Name, n, v.By))
						var b bytes.Buffer
						if err := a.Build(context.Background(), v.ID, &b); err != nil || !bytes.Equal(b.Bytes(), tt.data[n*100:][:100]) {
							t.Errorf("%s: view %s does not read back: %v", when, v.Name, err)
						}
					}
					slices.Sort(got)
					if !slices.Equal(got, tt.want) {
						t.Errorf("%s: views %q; want %q", when, got, tt.want)
					}
				}
				ctx := context.Background()
				a := with(tt.first)
				d, err := a.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{})
				if err != nil {
					t.Fatal(err)
				}
				if err := errors.Join(st.SetRef("data", d.ID), a.ReleasePins()); err != nil {
					t.Fatal(err)
				}
				if tt.cancel {
					cctx, cancel := context.WithCancel(ctx)
					s := tt.then[0].(slicer)
					s.end = func() error { cancel(); return cctx.Err() }
					c := with([]reassemble.Analyzer{s})
					if _, err := c.Rescan(cctx); !errors.Is(err, context.Canceled) {
						t.Fatalf("the rescan: %v; want it cancelled", err)
					}
					check("cancelled", c)
					return
				}
				a = with(tt.then)
				if _, err := a.Rescan(ctx); err != nil {
					t.Fatal(err)
				}
				check("rescanned", a)
				if err := a.ReleasePins(); err != nil {
					t.Fatal(err)
				}
				a = with(tt.then) // which has not settled
				rep, err := a.Rescan(ctx)
				if err != nil || rep.Tried+rep.Decomposed+rep.Revised != 0 {
					t.Errorf("rescanned again: %+v, %v; want nothing done", rep, err)
				}
				check("rescanned again", a)
				if err := errors.Join(st.SetRetention(0), a.ReleasePins()); err != nil {
					t.Fatal(err)
				}
				if _, err := a.GC(ctx, reassemble.GCOptions{}); err != nil {
					t.Fatal(err)
				}
				check("collected", a)
				if tt.gone != 0 {
					if ok, err := a.Exists(ref(tt.data[tt.gone*100:][:100]).Ref.ID); ok || err != nil {
						t.Errorf("slice %d after gc: %v, %v; want it gone", tt.gone, ok, err)
					}
				}
			})
		}
	}

	// Of two objects with a view in common, only the one analyzed again has its row changed.
	for _, disk := range []bool{false, true} {
		t.Run(fmt.Sprintf("in common, on disk %v", disk), func(t *testing.T) {
			var st reassemble.Store = memstore.New()
			if disk {
				fst, err := fsstore.Init(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { fst.Close() })
				st = fst
			}
			ctx := context.Background()
			reg := func(an slicer) *reassemble.Registry {
				r := reassemble.NewRegistry()
				r.RegisterOp(splice.Op{})
				r.RegisterAnalyzer(an, 1)
				return r
			}
			a := newArchive(t, st, reg(one))
			for _, b := range [][]byte{x, y} {
				if _, err := a.Ingest(ctx, bytes.NewReader(b), reassemble.Hint{}); err != nil {
					t.Fatal(err)
				}
			}
			xID, yID, view := ref(x).Ref.ID, ref(y).Ref.ID, ref(x[100:200]).Ref.ID
			a = newArchive(t, st, reg(slicer{name: "slicer", version: 2, gives: "m.a=1"}))
			if _, err := a.RescanOf(ctx, []reassemble.Hash{xID}); err != nil {
				t.Fatal(err)
			}
			got, err := a.ViewsOf(view)
			if err != nil {
				t.Fatal(err)
			}
			want := []reassemble.View{{Of: xID, ID: view, Name: "m.a", By: "slicer@2"}, {Of: yID, ID: view, Name: "a", By: "slicer@1"}}
			byName := func(a, b reassemble.View) int { return strings.Compare(b.Name, a.Name) }
			slices.SortFunc(got, byName)
			if !slices.Equal(got, want) {
				t.Errorf("views %v; want %v", got, want)
			}
		})
	}
}
