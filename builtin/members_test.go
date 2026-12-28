package builtin

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	gzipana "github.com/W-Floyd/go-reassemble/analyze/gzip"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// unjoining hides that an analyzer is a Concatenator: a store it filled is one from before.
type unjoining struct{ reassemble.Analyzer }

// refusing is an analyzer that decomposes nothing.
type refusing struct{ reassemble.Analyzer }

func (refusing) Analyze(context.Context, reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) {
	return nil, errors.New("refused")
}

func gzMember(name string, b []byte) []byte {
	var out bytes.Buffer
	w, _ := gzip.NewWriterLevel(&out, 6)
	w.Name = name
	w.Write(b)
	w.Close()
	return out.Bytes()
}

// TestMembers: a gzip of several members gives, as a view, what they decode to end to end,
// decomposed and not stored twice, whether it is ingested now or was before and is rescanned;
// and nothing if that is not surely all of it.
func TestMembers(t *testing.T) {
	noise := func(seed uint64, n int) []byte {
		b, r := make([]byte, n), rand.New(rand.NewPCG(seed, 7))
		for i := range b {
			b[i] = "0123456789abcdef"[r.IntN(16)]
		}
		return b
	}
	gzs := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, gzMember("", p)...)
		}
		return out
	}
	files := []file{{"a", noise(1, 5000)}, {"dir/big", noise(2, 900_000)}, {"z", noise(3, 70_000)}}
	tarred := makeTar(files)
	holey := []file{{"h", slices.Concat(noise(9, 200_000), make([]byte, 300_000), noise(10, 50_000))}}
	holed := makeTar(holey)
	a, b, c := noise(4, 40_000), noise(5, 90_000), noise(6, 10)
	two := gzs(a, b)
	badCRC, badSize, badMid := bytes.Clone(two), bytes.Clone(two), gzs(a, b, c)
	badCRC[len(two)-8] ^= 1
	badSize[len(two)-4] ^= 1
	badMid[len(gzs(a))-8] ^= 1
	badStream := bytes.Clone(two)
	badStream[len(gzs(a))+10] = 0xff // a block of no type
	random := make([]byte, 60_000)   // which deflate stores
	for i, r := 0, rand.New(rand.NewPCG(8, 9)); i < len(random); i++ {
		random[i] = byte(r.Uint32())
	}
	zeros := make([]byte, 100_000)

	type test struct {
		name   string
		gz     []byte
		want   []byte // the joined file, nil for none
		view   string // its name, if not x.img
		files  []file // in it
		opaque bool   // the gzip is kept whole
		alone  bool   // the parts are files, not made up
	}
	tests := []test{
		{name: "tar in members of one size", gz: gzs(cut(tarred, 100_000)...), want: tarred, files: files},
		{name: "tar in two", gz: gzs(cut(tarred, len(tarred)/2+1)...), want: tarred, files: files},
		{name: "tar in many small members", gz: gzs(cut(tarred, 4096)...), want: tarred, files: files},
		{name: "tar with a file partly zeros", gz: gzs(cut(holed, 8192)...), want: holed, files: holey},
		{name: "of no format, unequal", gz: gzs(a, b, c), want: slices.Concat(a, b, c)},
		{name: "an empty member first, between and last", gz: gzs(nil, a, nil, b, nil), want: slices.Concat(a, b)},
		{name: "one member not empty", gz: gzs(a, nil), want: a},
		{name: "empty members", gz: gzs(nil, nil)},
		{name: "zeros between and after", gz: slices.Concat(gzs(a), make([]byte, 600), gzs(b), make([]byte, 5)), want: slices.Concat(a, b)},
		{name: "bytes after", gz: append(bytes.Clone(two), "not a member"...), want: slices.Concat(a, b)},
		{name: "zeros, then bytes after", gz: append(append(bytes.Clone(two), make([]byte, 90)...), "\x1e\x8b"...), want: slices.Concat(a, b)},
		{name: "the same member again", gz: gzs(a, b, a, a), want: slices.Concat(a, b, a, a)},
		{name: "zeros, mostly", gz: gzs(zeros, zeros, a, zeros), want: slices.Concat(zeros, zeros, a, zeros)},
		{name: "zeros only", gz: gzs(zeros, zeros), want: slices.Concat(zeros, zeros)},
		{name: "incompressible", gz: gzs(random, a), want: slices.Concat(random, a)},
		{name: "named by the first", gz: slices.Concat(gzMember("y.bin", a), gzs(b)), want: slices.Concat(a, b), view: "y.bin"},
		{name: "files of their own", gz: slices.Concat(gzMember("y", a), gzMember("z", b)), want: slices.Concat(a, b), view: "y", alone: true},

		{name: "the most members", gz: bytes.Repeat(gzs(c), 4096), want: bytes.Repeat(c, 4096)},

		{name: "too many members", gz: bytes.Repeat(gzs(c), 4097)},
		{name: "one member", gz: gzs(a), alone: true},
		{name: "one member and bytes after", gz: append(gzs(a), "bytes"...), alone: true},
		{name: "last CRC wrong", gz: badCRC},
		{name: "last size wrong", gz: badSize},
		{name: "middle CRC wrong", gz: badMid},
		{name: "last stream damaged", gz: badStream, opaque: true},
		{name: "last cut in its trailer", gz: two[:len(two)-1], opaque: true},
		{name: "last cut in its stream", gz: two[:len(two)-1000], opaque: true},
		{name: "last cut in its header", gz: two[:len(gzs(a))+9]},
		{name: "last cut after a byte", gz: two[:len(gzs(a))+1]},
		{name: "last of three cut in its header", gz: gzs(a, b, c)[:len(two)+9]},
		{name: "last of three cut after a byte, past zeros", gz: slices.Concat(two, make([]byte, 700), []byte{0x1f})},
		{name: "last of three with reserved flags", gz: slices.Concat(two, []byte{0x1f, 0x8b, 8, 0xe0}, gzs(c)[4:])},
	}
	if mke2fs() != "" {
		big := []file{{"a", noise(1, 5000)}, {"big", noise(2, 1_900_000)}, {"z", noise(3, 70_000)}}
		img := makeExt4(t, big, "4M", "-t", "ext4", "-b", "4096")
		tests = append(tests,
			test{name: "ext4 in 2", gz: gzs(cut(img, len(img)/2)...), want: img, files: big},
			test{name: "ext4 in 16", gz: gzs(cut(img, len(img)/16)...), want: img, files: big})
	}
	reg := Registry()
	old := reg.Clone()
	if err := old.ReplaceAnalyzer(unjoining{gzipana.Analyzer{}}); err != nil {
		t.Fatal(err)
	}
	shut := reg.Clone()
	if err := shut.ReplaceAnalyzer(refusing{deflate.Analyzer{}}); err != nil {
		t.Fatal(err)
	}
	id := func(b []byte) reassemble.Hash { return reassemble.DefaultHash.Sum(b) }
	for _, tt := range tests {
		for _, how := range []string{"ingest", "ingest, members opaque", "rescan", "rescan of it"} {
			t.Run(tt.name+"/"+how, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				fs, err := fsstore.Init(filepath.Join(t.TempDir(), "s"))
				if err != nil {
					t.Fatal(err)
				}
				defer fs.Close()
				for _, st := range []reassemble.Store{memstore.New(), fs} {
					in, reg := old, reg
					switch how {
					case "ingest":
						in = reg
					case "ingest, members opaque":
						in, reg = shut, shut
					}
					ar := newArchive(t, st, in, reassemble.WithLog(t.Logf))
					d, err := ar.Ingest(ctx, bytes.NewReader(tt.gz), reassemble.Hint{Path: "d/x.img.gz"})
					if err != nil {
						t.Fatal(err)
					}
					if err := st.SetRef("x", d.ID); err != nil {
						t.Fatal(err)
					}
					if in == old {
						if vs, err := st.Views(d.ID); err != nil || len(vs) != 0 {
							t.Fatalf("views before: %v, %v", vs, err)
						}
						ar = newArchive(t, st, reg, reassemble.WithLog(t.Logf))
						var rep reassemble.RescanReport
						if how == "rescan" {
							rep, err = ar.Rescan(ctx)
						} else {
							rep, err = ar.RescanOf(ctx, []reassemble.Hash{d.ID})
						}
						if err != nil || (rep.Joined == 1) != (tt.want != nil) || rep.Tried+rep.Revised != 0 {
							t.Fatalf("rescan: %+v, %v", rep, err)
						}
					}
					if rep, err := newArchive(t, st, reg).Rescan(ctx); err != nil || rep.Joined+rep.Tried+rep.Revised != 0 && !(tt.opaque && in == shut) { // a member cut short with its gzip is tried again
						t.Errorf("rescan again: %+v, %v; want nothing done", rep, err)
					}
					if err := ar.ReleasePins(); err != nil {
						t.Fatal(err)
					}
					if _, err := ar.GC(ctx, reassemble.GCOptions{PruneRecipes: true}); err != nil {
						t.Fatal(err)
					}
					b := newArchive(t, st, reg)
					builds := func(h reassemble.Hash, want []byte) {
						t.Helper()
						var got bytes.Buffer
						if err := b.Build(ctx, h, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
							t.Errorf("%s of %d bytes does not build: %v", h, len(want), err)
						}
					}
					builds(d.ID, tt.gz)
					if _, err := st.BlobSize(d.ID); (err == nil) != tt.opaque {
						t.Errorf("the gzip's blob: %v; want it kept: %v", err, tt.opaque)
					}
					vs, err := st.Views(d.ID)
					if err != nil {
						t.Fatal(err)
					}
					syn, err := st.Note(reassemble.SyntheticNote)
					if err != nil {
						t.Fatal(err)
					}
					if tt.alone && in != shut && slices.Contains(syn, id(a).String()) {
						t.Error("a file is marked made up")
					}
					if tt.want == nil {
						if len(vs) != 0 {
							t.Errorf("views %v, want none", vs)
						}
						continue
					}
					name := tt.view
					if name == "" {
						name = "x.img"
					}
					if want := (reassemble.View{Of: d.ID, ID: id(tt.want), Name: name, By: "members@1"}); len(vs) != 1 || vs[0] != want {
						t.Fatalf("views %+v, want %+v", vs, want)
					}
					j := vs[0].ID
					builds(j, tt.want)
					if real, err := st.Note(reassemble.RealNote); err != nil || slices.Contains(syn, j.String()) && !slices.Contains(real, j.String()) {
						t.Errorf("the joined file is marked made up: %v", err)
					}
					if _, err := st.BlobSize(j); err == nil && !bytes.Equal(tt.want, a) {
						t.Error("the joined file is stored whole")
					}
					rnd := rand.New(rand.NewPCG(uint64(len(tt.gz)), 1))
					for range 40 {
						lo := rnd.IntN(len(tt.want))
						hi := lo + 1 + rnd.IntN(min(len(tt.want)-lo, 150_000))
						r, err := b.OpenRange(ctx, j, int64(lo), int64(hi-lo))
						if err != nil {
							t.Fatal(err)
						}
						got, err := io.ReadAll(r)
						r.Close()
						if err != nil || !bytes.Equal(got, tt.want[lo:hi]) {
							t.Fatalf("[%d,%d): %d bytes, %v", lo, hi, len(got), err)
						}
					}
					if tt.files == nil {
						continue
					}
					rs, err := st.Recipes(j)
					if err != nil {
						t.Fatal(err)
					}
					l := reassemble.ListMembers(rs)
					if l == nil {
						t.Fatal("the joined file lists nothing")
					}
					for _, f := range tt.files {
						i := slices.IndexFunc(l.Members, func(m reassemble.ListedMember) bool { return m.Name == f.name })
						if i < 0 {
							t.Errorf("%s is not listed", f.name)
							continue
						}
						builds(l.Members[i].Member, f.data)
					}
					// Decomposed, its bytes are stored once: none as a member's content.
					if err := st.Blobs(func(h reassemble.Hash, n int64) error {
						ps, err := st.Parents(h)
						if slices.ContainsFunc(ps, func(p reassemble.Hash) bool { return decodesTo(st, p, h) }) {
							t.Errorf("a member's content of %d bytes is still a blob", n)
						}
						return err
					}); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

// TestMembersShared: files in members of the same content, one after another or at once: a part
// of one is by then a range of another, built from files both have.
func TestMembersShared(t *testing.T) {
	var files []file
	r := rand.New(rand.NewPCG(3, 4))
	for i := range 60 {
		b := make([]byte, 20_000)
		for k := range b {
			b[k] = "0123456789abcdef"[r.IntN(16)]
		}
		files = append(files, file{fmt.Sprint("f", i), b})
	}
	var gzs, plain [][]byte
	for _, n := range []int{20, 60, 40} {
		b := makeTar(files[:n])
		var gz []byte
		for _, p := range cut(b, 7000) {
			gz = append(gz, gzMember("", p)...)
		}
		gzs, plain = append(gzs, gz), append(plain, b)
	}
	old := Registry()
	if err := old.ReplaceAnalyzer(unjoining{gzipana.Analyzer{}}); err != nil {
		t.Fatal(err)
	}
	for _, how := range []string{"in turn", "at once", "rescan"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			fs, err := fsstore.Init(filepath.Join(t.TempDir(), "s"))
			if err != nil {
				t.Fatal(err)
			}
			defer fs.Close()
			for _, st := range []reassemble.Store{memstore.New(), fs} {
				reg := Registry()
				if how == "rescan" {
					reg = old
				}
				a := newArchive(t, st, reg)
				g, gctx := errgroup.WithContext(ctx)
				if how != "at once" {
					g.SetLimit(1)
				}
				for _, gz := range gzs {
					g.Go(func() error {
						d, err := a.Ingest(gctx, bytes.NewReader(gz), reassemble.Hint{Path: "x.tar.gz"})
						if err != nil {
							return err
						}
						return st.SetRef(d.ID.String(), d.ID)
					})
				}
				if err := g.Wait(); err != nil {
					t.Fatal(err)
				}
				b := newArchive(t, st, Registry())
				if rep, err := b.Rescan(ctx); err != nil || how == "rescan" && rep.Joined != 3 || how == "in turn" && rep.Joined != 0 {
					t.Fatalf("rescan: %+v, %v", rep, err)
				}
				for i := range gzs {
					vs, err := st.Views(reassemble.DefaultHash.Sum(gzs[i]))
					if err != nil || len(vs) != 1 || vs[0].ID != reassemble.DefaultHash.Sum(plain[i]) {
						t.Fatalf("views %v, %v", vs, err)
					}
					for _, want := range [][]byte{gzs[i], plain[i]} {
						var got bytes.Buffer
						if err := b.Build(ctx, reassemble.DefaultHash.Sum(want), &got); err != nil || !bytes.Equal(got.Bytes(), want) {
							t.Errorf("%d bytes do not build: %v", len(want), err)
						}
					}
				}
			}
		})
	}
}

// TestMembersPacked: contents pack made deltas before their file was joined are then ranges of it.
func TestMembersPacked(t *testing.T) {
	old := Registry()
	if err := old.ReplaceAnalyzer(unjoining{gzipana.Analyzer{}}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	st := memstore.New()
	a := newArchive(t, st, old, reassemble.WithLog(t.Logf))
	var gzs [][]byte
	r := rand.New(rand.NewPCG(5, 6))
	body := make([]byte, 600_000)
	for i := range body {
		body[i] = "0123456789abcdef"[r.IntN(16)]
	}
	for i := range 2 {
		b := bytes.Clone(body)
		for k := 1000; k < len(b); k += 50_000 {
			b[k+i] = 'x'
		}
		var gz []byte
		for _, p := range cut(makeTar([]file{{"f", b}}), 200_000) {
			gz = append(gz, gzMember("", p)...)
		}
		d, err := a.Ingest(ctx, bytes.NewReader(gz), reassemble.Hint{Path: "x.tar.gz"})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetRef(fmt.Sprint(i), d.ID); err != nil {
			t.Fatal(err)
		}
		gzs = append(gzs, gz)
	}
	deltas := func() (n int) {
		if err := st.AllRecipes(func(r *reassemble.Recipe) error {
			if r.Meta != nil && r.Meta.Analyzer == "delta" {
				n++
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := a.Pack(ctx); err != nil || deltas() == 0 {
		t.Fatalf("pack: %d deltas, %v", deltas(), err)
	}
	b := newArchive(t, st, Registry())
	if rep, err := b.Rescan(ctx); err != nil || rep.Joined != 2 {
		t.Fatalf("rescan: %+v, %v", rep, err)
	}
	if n := deltas(); n != 0 {
		t.Errorf("%d members' contents are still deltas", n)
	}
	for _, gz := range gzs {
		var got bytes.Buffer
		if err := b.Build(ctx, reassemble.DefaultHash.Sum(gz), &got); err != nil || !bytes.Equal(got.Bytes(), gz) {
			t.Errorf("does not build: %v", err)
		}
	}
}

// decodesTo is whether a recipe has p decode to h: h encoded, or p inflated.
func decodesTo(st reassemble.Store, p, h reassemble.Hash) bool {
	rs, _ := st.Recipes(p)
	return slices.ContainsFunc(rs, func(r *reassemble.Recipe) bool {
		to, ok := Registry().Encoded(r)
		return ok && to == h
	})
}

// TestOneMember: a gzip of one member stores what it did before members were joined.
func TestOneMember(t *testing.T) {
	old := Registry()
	if err := old.ReplaceAnalyzer(unjoining{gzipana.Analyzer{}}); err != nil {
		t.Fatal(err)
	}
	inputs := func(r *reassemble.Recipe) (out []string) {
		for _, in := range r.Inputs {
			if in.Ref != nil {
				out = append(out, in.Ref.ID.String())
			} else {
				out = append(out, fmt.Sprintf("%x", in.Data))
			}
		}
		return out
	}
	text := bytes.Repeat([]byte("one member's line\n"), 5000)
	for name, gz := range map[string][]byte{
		"alone":       gzMember("", text),
		"named":       gzMember("a", text),
		"padded":      append(gzMember("", text), make([]byte, 600)...),
		"bytes after": append(gzMember("", text), "bytes"...),
		"of a tar":    gzMember("", makeTar([]file{{"a", text}, {"b", nil}})),
	} {
		var has [2][]string
		for i, reg := range []*reassemble.Registry{old, Registry()} {
			st := memstore.New()
			ctx := context.Background()
			if _, err := newArchive(t, st, reg).Ingest(ctx, bytes.NewReader(gz), reassemble.Hint{Path: "x.gz"}); err != nil {
				t.Fatal(err)
			}
			add := func(v ...any) error { has[i] = append(has[i], fmt.Sprintln(v...)); return nil }
			for _, err := range []error{
				st.Blobs(func(h reassemble.Hash, n int64) error {
					for _, kind := range []string{"", "deflate", "#members"} {
						tried, err := st.Tried(h, kind)
						if err != nil {
							return err
						}
						add("tried", h, kind, tried)
					}
					return add("blob", h, n)
				}),
				st.AllRecipes(func(r *reassemble.Recipe) error { return add("recipe", r.Target.ID, r.Op, string(r.Params), inputs(r)) }),
				st.ViewRows(func(v reassemble.View) error { return add("view", v) }),
				st.PathRows(func(k string, h reassemble.Hash) error { return add("path", k, h) }),
			} {
				if err != nil {
					t.Fatal(err)
				}
			}
			for _, ns := range []string{reassemble.SyntheticNote, reassemble.RealNote} {
				vs, err := st.Note(ns)
				if err != nil {
					t.Fatal(err)
				}
				slices.Sort(vs)
				add(ns, vs)
			}
			slices.Sort(has[i])
		}
		if !slices.Equal(has[0], has[1]) {
			t.Errorf("%s: stored\n%v\nwant\n%v", name, has[1], has[0])
		}
	}
}
