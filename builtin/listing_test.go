package builtin

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/listtest"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// cpioEntry is a newc header and its data; name is written as given.
type cpioEntry struct {
	name             string
	mode, ino, nlink int
	data             string
}

func cpioOf(es ...cpioEntry) []byte {
	var b bytes.Buffer
	pad := func() {
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
	}
	for _, e := range append(es, cpioEntry{name: "TRAILER!!!", nlink: 1}) {
		fmt.Fprintf(&b, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			e.ino, e.mode, 0, 0, e.nlink, 0, len(e.data), 0, 0, 0, 0, len(e.name)+1, 0)
		b.WriteString(e.name)
		b.WriteByte(0)
		pad()
		b.WriteString(e.data)
		pad()
	}
	return b.Bytes()
}

// listed is what the recipes of h list: "path mode", then "empty" or its content's length and
// first bytes. inflated members are read inflated.
func listed(t *testing.T, a *reassemble.Archive, r *reassemble.Recipe) []string {
	t.Helper()
	var out []string
	for _, e := range r.Meta.Entries {
		if e.Kind == "ext4-metadata" {
			continue
		}
		var b bytes.Buffer
		if err := a.Build(context.Background(), r.Inputs[e.Input].Ref.ID, &b); err != nil {
			t.Fatal(err)
		}
		data := b.Bytes()
		if e.Kind == "deflate" {
			var err error
			if data, err = io.ReadAll(flate.NewReader(&b)); err != nil {
				t.Fatal(err)
			}
		}
		if e.Empty != (len(data) == 0) {
			t.Errorf("%s: Empty is %v, of %d bytes", e.Path, e.Empty, len(data))
		}
		what := "empty"
		if len(data) > 0 {
			what = fmt.Sprintf("%d %.4s", len(data), data)
		}
		out = append(out, e.Path+" "+e.Mode+" "+what)
	}
	for _, e := range r.Meta.Empty {
		out = append(out, e.Path+" "+e.Mode+" empty")
	}
	slices.Sort(out)
	return out
}

// Every regular file a container holds is in its recipe's meta, the same whether it was
// streamed or read in place, and Relist gives it to a recipe an earlier version stored, reading
// no member: they are deleted first.
func TestContainersListEveryFile(t *testing.T) {
	big := strings.Repeat("big file ", 9000)
	tarOf := func(hs ...tar.Header) []byte {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for _, h := range hs {
			data := h.Uname // its content, by what the header has room for
			h.Uname, h.Size = "", int64(len(data))
			if err := w.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
			io.WriteString(w, data)
		}
		w.Close()
		return b.Bytes()
	}
	zipOf := func(fs ...zip.FileHeader) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		for _, h := range fs {
			data := h.Comment
			h.Comment = ""
			fw, err := w.CreateHeader(&h)
			if err != nil {
				t.Fatal(err)
			}
			io.WriteString(fw, data)
		}
		w.Close()
		return b.Bytes()
	}
	unix := func(name string, method uint16, mode os.FileMode, data string) zip.FileHeader {
		h := zip.FileHeader{Name: name, Method: method, Comment: data}
		h.SetMode(mode)
		return h
	}
	const reg, dir = 0o100000, 0o040000
	// Many empty files, their names random: over MaxInline of residue, with no run of zeros.
	var many []zip.FileHeader
	var manyWant []string
	for range 100 {
		n := rand.Text()
		many = append(many, unix(n, zip.Store, 0o644, ""))
		manyWant = append(manyWant, n+" 644 empty")
	}
	slices.Sort(manyWant)
	type test struct {
		name string
		data []byte
		want []string
	}
	tests := []test{
		{"tar", tarOf(
			tar.Header{Name: "d/", Mode: 0o755, Typeflag: tar.TypeDir},
			tar.Header{Name: "d/empty", Mode: 0o600, Typeflag: tar.TypeReg},
			tar.Header{Name: "d/big", Mode: 0o755, Typeflag: tar.TypeReg, Uname: big},
			tar.Header{Name: "small", Mode: 0o644, Typeflag: tar.TypeReg, Uname: "small"},
			tar.Header{Name: "hard", Linkname: "d/big", Mode: 0o755, Typeflag: tar.TypeLink},
			tar.Header{Name: "hard2", Linkname: "./hard", Mode: 0o755, Typeflag: tar.TypeLink},
			tar.Header{Name: "hardempty", Linkname: "d/empty", Mode: 0o600, Typeflag: tar.TypeLink},
			tar.Header{Name: "stray", Linkname: "elsewhere", Mode: 0o600, Typeflag: tar.TypeLink},
			tar.Header{Name: "sym", Linkname: "d/big", Mode: 0o777, Typeflag: tar.TypeSymlink},
		), []string{"d/big 755 81000 big ", "d/empty 600 empty", "hard 755 81000 big ", "hard2 755 81000 big ", "hardempty 600 empty", "small 644 5 smal"}},
		{"tar, only empty", tarOf(tar.Header{Name: "a", Mode: 0o644, Typeflag: tar.TypeReg}, tar.Header{Name: "b", Mode: 0o600, Typeflag: tar.TypeReg}),
			[]string{"a 644 empty", "b 600 empty"}},
		{"cpio", cpioOf(
			cpioEntry{"d", dir | 0o755, 1, 2, ""},
			cpioEntry{"d/empty", reg | 0o600, 2, 1, ""},
			cpioEntry{"link1", reg | 0o755, 3, 3, ""},
			cpioEntry{"link2", reg | 0o755, 3, 3, ""},
			cpioEntry{"d/big", reg | 0o755, 3, 3, big},
			cpioEntry{"after", reg | 0o644, 4, 2, "after"},
			cpioEntry{"afterlink", reg | 0o644, 4, 2, ""},
			cpioEntry{"empty1", reg | 0o644, 5, 2, ""},
			cpioEntry{"empty2", reg | 0o644, 5, 2, ""},
			cpioEntry{"sym", 0o120777, 6, 1, "d/big"},
		), []string{"after 644 5 afte", "afterlink 644 5 afte", "d/big 755 81000 big ", "d/empty 600 empty", "empty1 644 empty", "empty2 644 empty", "link1 755 81000 big ", "link2 755 81000 big "}},
		// The second archive's inode 3 is another file.
		{"cpio, two archives", append(cpioOf(cpioEntry{"a", reg | 0o644, 3, 2, "aaaaa"}), cpioOf(cpioEntry{"b", reg | 0o644, 3, 2, ""})...),
			[]string{"a 644 5 aaaa", "b 644 empty"}},
		{"cpio, only empty", cpioOf(cpioEntry{"a", reg | 0o644, 1, 1, ""}, cpioEntry{"b", reg | 0o600, 2, 1, ""}),
			[]string{"a 644 empty", "b 600 empty"}},
		{"zip", zipOf(
			unix("d/", zip.Store, 0o755|os.ModeDir, ""),
			unix("d/empty", zip.Store, 0o600, ""),
			unix("d/deflated-empty", zip.Deflate, 0o640, ""),
			unix("d/big", zip.Deflate, 0o755, big),
			unix("stored", zip.Store, 0o644, "stored"),
		), []string{"d/big 755 81000 big ", "d/deflated-empty 640 empty", "d/empty 600 empty", "stored 644 6 stor"}},
		{"zip, only empty, stored", zipOf(unix("a", zip.Store, 0o644, ""), unix("b", zip.Store, 0o600, "")),
			[]string{"a 644 empty", "b 600 empty"}},
		{"zip, only empty, deflated", zipOf(unix("a", zip.Deflate, 0o644, "")), []string{"a 644 empty"}},
		{"zip, only empty, its own bytes many", zipOf(many...), manyWant},
	}
	if mke2fs() != "" {
		args := []string{"-t", "ext4", "-b", "4096", "-O", "^has_journal"}
		inline := []string{"-t", "ext4", "-b", "4096", "-I", "256", "-O", "^has_journal,inline_data"}
		tests = append(tests,
			test{"ext4", makeExt4(t, []file{{"d/empty", nil}, {"d/big", []byte(big)}, {"small", []byte("small")}}, "4M", args...),
				[]string{"d/big 644 81000 big ", "d/empty 644 empty", "small 644 5 smal"}},
			test{"ext4, lost+found", makeExt4(t, []file{{"lost+found/#12", []byte(big)}, {"small", []byte("small")}}, "4M", args...),
				[]string{"lost+found/#12 644 81000 big ", "small 644 5 smal"}},
			test{"ext2", makeExt4(t, []file{{"d/empty", nil}, {"d/big", []byte(big)}, {"small", []byte("small")}}, "4M", "-t", "ext2", "-b", "1024"),
				[]string{"d/big 644 81000 big ", "d/empty 644 empty", "small 644 5 smal"}},
			test{"ext4, only empty", makeExt4(t, []file{{"d/empty", nil}}, "4M", args...), []string{"d/empty 644 empty"}},
			test{"ext4, hard links", ext4WithLinks(t, big, args...), []string{"big 755 81000 big ", "e1 600 empty", "e2 600 empty", "link 755 81000 big "}},
			// Its second block of group descriptors is in group 16.
			test{"ext4, meta_bg", makeExt4(t, []file{{"d/empty", nil}, {"d/big", []byte(big)}, {"small", []byte("small")}}, "8M", "-t", "ext4", "-b", "1024", "-g", "256", "-O", "^has_journal,^resize_inode,meta_bg,64bit"),
				[]string{"d/big 644 81000 big ", "d/empty 644 empty", "small 644 5 smal"}},
			// Within i_block, past it in an xattr, and in blocks.
			test{"ext4, inline data", makeExt4(t, []file{{"d/empty", nil}, {"d/big", []byte(big)}, {"tiny", []byte("tiny")}, {"d/small", []byte(big[:100])}}, "4M", inline...),
				[]string{"d/big 644 81000 big ", "d/empty 644 empty", "d/small 644 100 big ", "tiny 644 4 tiny"}},
			test{"ext4, inline data, hard links", ext4WithLinks(t, big[:100], inline...), []string{"big 755 100 big ", "e1 600 empty", "e2 600 empty", "link 755 100 big "}},
		)
	}
	ctx := context.Background()
	recipeOf := func(t *testing.T, st reassemble.Store, h reassemble.Hash) *reassemble.Recipe {
		t.Helper()
		rs, err := st.Recipes(h)
		if err != nil || len(rs) != 1 {
			t.Fatalf("%d recipes (%v), want 1", len(rs), err)
		}
		return rs[0]
	}
	from := map[string]int{}
	for _, an := range Registry().Analyzers() {
		if rl, ok := an.(reassemble.Relister); ok {
			from[an.ID().Name], _ = rl.Relists()
		}
	}
	// earlier is r's meta as the earliest version relisted stored it.
	earlier := func(t *testing.T, r *reassemble.Recipe) *reassemble.Meta {
		id, err := reassemble.ParseOpID(r.Meta.Analyzer)
		if err != nil {
			t.Fatal(err)
		}
		id.Version = from[id.Name]
		m := *r.Meta
		m.Analyzer, m.Empty, m.Entries = id.String(), nil, nil
		seen := map[int]bool{}
		for _, e := range r.Meta.Entries {
			e.Empty = false
			if seen[e.Input] { // a link
				if id.Name != "ext4" {
					continue
				}
				e.Mode = ""
			}
			seen[e.Input] = true
			m.Entries = append(m.Entries, e)
		}
		return &m
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var metas []*reassemble.Meta
			for _, way := range []string{"streamed", "in place"} {
				reg := Registry()
				if way == "in place" {
					for _, an := range reg.Analyzers() {
						if rl, ok := an.(reassemble.Relister); ok {
							if err := reg.ReplaceAnalyzer(struct {
								reassemble.Analyzer
								reassemble.Relister
							}{an, rl}); err != nil {
								t.Fatal(err)
							}
						}
					}
				}
				st, err := fsstore.Init(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { st.Close() }) // after the archives
				var logged []string
				a := newArchive(t, st, reg, reassemble.WithRebuildAll(true), reassemble.WithLog(func(f string, args ...any) { logged = append(logged, fmt.Sprintf(f, args...)) }))
				d, err := a.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "c"})
				if err != nil {
					t.Fatal(err)
				}
				for _, l := range logged {
					if strings.Contains(l, "stream failed") || strings.Contains(l, "rejected") {
						t.Errorf("%s: %s", way, l)
					}
				}
				r := recipeOf(t, st, d.ID)
				if got := listed(t, a, r); !slices.Equal(got, tt.want) {
					t.Errorf("%s: lists\n%q, want\n%q", way, got, tt.want)
				}
				var got bytes.Buffer
				if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
					t.Errorf("%s: rebuilt otherwise (%v)", way, err)
				}
				listtest.Check(t, st)
				m := *r.Meta
				m.Created = ""
				metas = append(metas, &m)

				// As stored before, by both kinds of store.
				id, err := r.ID()
				if err != nil {
					t.Fatal(err)
				}
				if err := st.ReplaceMeta(d.ID, id, earlier(t, r)); err != nil {
					t.Fatal(err)
				}
				rep, err := a.RescanOf(ctx, []reassemble.Hash{d.ID})
				if err != nil || rep.Relisted != 1 || rep.Revised != 0 {
					t.Errorf("%s: RescanOf: %+v, %v, want it relisted, not revised", way, rep, err)
				}
				if now := recipeOf(t, st, d.ID); !reflect.DeepEqual(now.Meta, r.Meta) {
					t.Errorf("%s: relisted by RescanOf as\n%+v, want\n%+v", way, now.Meta, r.Meta)
				}
				listtest.Check(t, st)
				if err := st.ReplaceMeta(d.ID, id, earlier(t, r)); err != nil {
					t.Fatal(err)
				}
				if rep, err := a.Rescan(ctx); err != nil || rep.Relisted != 1 || rep.Revised != 0 || rep.Tried != 0 {
					t.Errorf("%s: Rescan: %+v, %v, want it relisted alone", way, rep, err)
				}
				var paths []string
				if err := st.MembersMatching(reassemble.MemberQuery{MaxSize: -1}, func(m reassemble.Membership) bool {
					if m.Container == d.ID && !strings.HasSuffix(m.Path, "#ext4-metadata") {
						paths = append(paths, m.Path)
					}
					return true
				}); err != nil {
					t.Fatal(err)
				}
				if slices.Sort(paths); len(paths) != len(tt.want) {
					t.Errorf("%s: indexed %q, want as many as %q", way, paths, tt.want)
				}

				mem := memstore.New()
				ma := reassemble.New(mem, reg) // not newArchive: objects are deleted under it
				t.Cleanup(func() { ma.Close() })
				if _, err := ma.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "c"}); err != nil {
					t.Fatal(err)
				}
				want := recipeOf(t, mem, d.ID).Meta
				if err := mem.ReplaceMeta(d.ID, id, earlier(t, r)); err != nil {
					t.Fatal(err)
				}
				for _, e := range r.Meta.Entries {
					if in := r.Inputs[e.Input].Ref; e.Kind != "ext4-metadata" && in.Size > reassemble.RelistReads {
						rs, _ := mem.Recipes(in.ID)
						for _, x := range rs {
							xid, _ := x.ID()
							if err := mem.TrashRecipe(in.ID, xid, "test"); err != nil {
								t.Fatal(err)
							}
						}
						if _, err := mem.BlobSize(in.ID); err == nil {
							if err := mem.TrashBlob(in.ID, "test"); err != nil {
								t.Fatal(err)
							}
						}
					}
				}
				listtest.Check(t, mem)
				lr, err := ma.Relist(ctx)
				if err != nil || lr.Listed != 1 || lr.Failed != 0 {
					t.Fatalf("%s: Relist: %+v, %v", way, lr, err)
				}
				empties := 0
				for _, w := range tt.want {
					if strings.HasSuffix(w, " empty") {
						empties++
					}
				}
				if lr.Empty != empties {
					t.Errorf("%s: gained %d empty files, want %d", way, lr.Empty, empties)
				}
				now := recipeOf(t, mem, d.ID)
				if nid, _ := now.ID(); nid != id {
					t.Errorf("%s: recipe %s became %s", way, id, nid)
				}
				if !slices.Equal(now.Meta.Entries, want.Entries) || !slices.Equal(now.Meta.Empty, want.Empty) || now.Meta.Analyzer != want.Analyzer {
					t.Errorf("%s: relisted as\n%+v, want\n%+v", way, now.Meta, want)
				}
				if lr, err := ma.Relist(ctx); err != nil || lr.Recipes != 0 {
					t.Errorf("%s: a second Relist: %+v, %v, want nothing to do", way, lr, err)
				}
			}
			if !reflect.DeepEqual(metas[0], metas[1]) {
				t.Errorf("streamed\n%+v, in place\n%+v", metas[0], metas[1])
			}
		})
	}
}

// ext4WithLinks is an image, made by mke2fs with args, of a file and an empty one, each with a
// second name.
func ext4WithLinks(t *testing.T, data string, args ...string) []byte {
	dir, img := t.TempDir(), filepath.Join(t.TempDir(), "fs.img")
	for _, f := range []struct {
		name, link, data string
		mode             os.FileMode
	}{{"big", "link", data, 0o755}, {"e1", "e2", "", 0o600}} {
		p := filepath.Join(dir, f.name)
		if err := os.WriteFile(p, []byte(f.data), f.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(p, filepath.Join(dir, f.link)); err != nil {
			t.Fatal(err)
		}
	}
	args = append([]string{"-q", "-F", "-d", dir}, args...)
	if out, err := exec.Command(mke2fs(), append(args, img, "4M")...).CombinedOutput(); err != nil {
		t.Fatalf("mke2fs: %v: %s", err, out)
	}
	b, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
