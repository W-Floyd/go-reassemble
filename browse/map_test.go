package browse_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/browse"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

type named struct {
	name string
	data []byte
}

func tarred(t *testing.T, fs ...named) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range fs {
		if err := w.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.data))}); err != nil {
			t.Fatal(err)
		}
		w.Write(f.data)
	}
	w.Close()
	return b.Bytes()
}

func zipped(t *testing.T, fs ...named) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range fs {
		fw, err := w.Create(f.name)
		if err != nil {
			t.Fatal(err)
		}
		fw.Write(f.data)
	}
	w.Close()
	return b.Bytes()
}

// drawn is n as lines, each node's name, size, files and what those are unpacked, and what is said of
// how it is stored.
func drawn(n *browse.MapNode, depth int, out *strings.Builder) {
	fmt.Fprintf(out, "%s%s %d/%d", strings.Repeat(" ", depth), n.Name, n.Size, max(n.Files, 1))
	if n.Held > 0 {
		fmt.Fprintf(out, " holds %d", n.Held)
	}
	if n.Container && n.Kids == nil {
		out.WriteString(" unread")
	}
	if n.Stored != "" {
		out.WriteString(" " + n.Stored)
	}
	if n.Places > 0 {
		fmt.Fprintf(out, " x%d", n.Places)
	}
	out.WriteString("\n")
	for _, k := range n.Kids {
		drawn(k, depth+1, out)
	}
}

// TestMap: a file or container is as large as it is itself, and a folder as the files in it; what
// containers hold is there all the way down, a joined file in the place of its parts, and "." and ".." are
// folders like any other.
func TestMap(t *testing.T) {
	rnd := func(seed byte, n int) []byte {
		b := make([]byte, n)
		rand.NewChaCha8([32]byte{seed}).Read(b)
		return b
	}
	text := bytes.Repeat([]byte("some text, over and over\n"), 4000) // 100,000 bytes, of which few are stored
	inner := zipped(t, named{"lib/a.so", rnd(1, 50_000)}, named{"b.txt", text}, named{"empty", nil})
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write(tarred(t, named{"d/c.bin", rnd(2, 20_000)}, named{"d/e.bin", rnd(3, 1000)}))
	w.Close()
	whole := zipped(t, named{"p", rnd(4, 30_000)}, named{"q", rnd(5, 30_000)})
	refs := []named{
		{"r/one.tar", tarred(t, named{"app/x.zip", inner}, named{"app/y.tar.gz", gz.Bytes()}, named{"./z", rnd(6, 5000)})},
		{"r/two.tar", tarred(t, named{"x.zip", inner}, named{"a/../parts/w.001", whole[:40_000]}, named{"a/../parts/w.002", whole[40_000:]})},
		{"s/plain", rnd(6, 5000)},
	}
	one, two, x, y := len(refs[0].data), len(refs[1].data), len(inner), gz.Len()
	var sizes []string // what a compressor makes of the same is not always as large
	for name, n := range map[string]int{
		"x.zip": x, "y.tar.gz": y, "w": len(whole), "app": x + y, "one.tar": one, "two.tar": two,
		"in one.tar": x + y + 5000, "in two.tar": x + len(whole), "r": one + two, "all": one + two + 5000,
	} {
		sizes = append(sizes, "{"+name+"}", strconv.Itoa(n))
	}
	sized := strings.NewReplacer(sizes...)
	for _, kind := range []string{"mem", "fs"} {
		t.Run(kind, func(t *testing.T) {
			st := newStore(t, kind)
			a := reassemble.New(st, builtin.Registry())
			ids := map[string]string{}
			for _, r := range refs {
				d, err := a.Ingest(t.Context(), bytes.NewReader(r.data), reassemble.Hint{Path: r.name})
				if err != nil {
					t.Fatal(err)
				}
				if err := st.SetRef(r.name, d.ID); err != nil {
					t.Fatal(err)
				}
				ids[r.name] = d.ID.String()
			}
			if rep, err := a.JoinParts(t.Context()); err != nil || rep.Joined != 1 {
				t.Fatalf("%+v, %v", rep, err)
			}
			h := browse.Handler(a)
			for _, tt := range []struct {
				name  string
				query url.Values
				code  int
				want  string
			}{
				{"all", url.Values{}, 200, `
 {all}/3
 r {r}/2
  two.tar {two.tar}/2 holds {in two.tar}
   a {w}/1
    .. {w}/1
     parts {w}/1
      w {w}/2 holds 60000
       p 30000/1 bytes
       q 30000/1 bytes
   x.zip {x.zip}/3 holds 150000 x2
    b.txt 100000/1 bytes
    lib 50000/1
     a.so 50000/1 bytes
    1 small 0/1
  one.tar {one.tar}/3 holds {in one.tar}
   app {app}/2
    x.zip {x.zip}/3 holds 150000 x2
     b.txt 100000/1 bytes
     lib 50000/1
      a.so 50000/1 bytes
     1 small 0/1
    y.tar.gz {y.tar.gz}/1 holds 23552
     y.tar 23552/2 holds 21000
      d 21000/2
       c.bin 20000/1 bytes
       e.bin 1000/1 bytes
   . 5000/1
    z 5000/1 bytes x2
 s 5000/1
  plain 5000/1 bytes x2
`},
				{"a folder of refs", url.Values{"prefix": {"s"}}, 200, `
s 5000/1
 plain 5000/1 bytes x2
`},
				{"small ones together", url.Values{"id": {ids["r/one.tar"]}, "parts": {"10"}}, 200, `
 {one.tar}/3 holds {in one.tar}
 app {app}/2
  x.zip {x.zip}/3 holds 150000 x2
   b.txt 100000/1 bytes
   lib 50000/1
    a.so 50000/1 bytes
   1 small 0/1
  y.tar.gz {y.tar.gz}/1 holds 23552
   y.tar 23552/2 holds 21000
    d 21000/2
     c.bin 20000/1 bytes
     1 small 1000/1
 1 small 5000/1
`},
				{"a folder in a container", url.Values{"id": {ids["r/two.tar"]}, "dir": {"a/../parts"}}, 200, `
parts {w}/1
 w {w}/2 holds 60000
  p 30000/1 bytes
  q 30000/1 bytes
`},
				{"a file", url.Values{"id": {ids["s/plain"]}}, 200, "\n 5000/1\n"},
				{"no such folder", url.Values{"id": {ids["r/two.tar"]}, "dir": {"part"}}, 404, ""},
				{"what .. would be of a folder", url.Values{"id": {ids["r/two.tar"]}, "dir": {"parts"}}, 404, ""},
				{"no such object", url.Values{"id": {strings.Repeat("0", 64)}}, 404, ""},
				{"no hash", url.Values{"id": {"x"}}, 400, ""},
			} {
				var m browse.Map
				for code := 0; m.Root == nil; {
					r := httptest.NewRecorder()
					h.ServeHTTP(r, httptest.NewRequest("GET", "/api/map?"+tt.query.Encode(), nil))
					if code = r.Code; code != tt.code {
						t.Fatalf("%s: %d %s", tt.name, code, r.Body)
					}
					if code != 200 {
						break
					}
					if err := json.Unmarshal(r.Body.Bytes(), &m); err != nil {
						t.Fatal(err)
					}
				}
				if tt.code != 200 {
					continue
				}
				var got strings.Builder
				drawn(m.Root, 0, &got)
				if want := sized.Replace(tt.want[1:]); got.String() != want {
					t.Errorf("%s:\n%swant:\n%s", tt.name, got.String(), want)
				}
			}
		})
	}
}

// held waits for goOn before it says what a container with a file named name holds.
type held struct {
	*memstore.Store
	name string
	goOn chan struct{}
}

func (s held) MemberFiles(ctx context.Context, ms []reassemble.ListedMember) ([]reassemble.MemberFile, error) {
	if slices.ContainsFunc(ms, func(m reassemble.ListedMember) bool { return m.Name == s.name }) {
		<-s.goOn
	}
	return s.Store.MemberFiles(ctx, ms)
}

// TestMapDraft: until all is read, a map has a draft, whose sizes are the map's. A container that is
// little of the whole is not read.
func TestMapDraft(t *testing.T) {
	big, little := make([]byte, 1_000_000), zipped(t, named{"in", []byte("a")})
	rand.NewChaCha8([32]byte{}).Read(big)
	inner := zipped(t, named{"in", big[:500_000]}, named{"zeros", make([]byte, 500_000)})
	outer := tarred(t, named{"x.zip", inner}, named{"y", big[500_000:]}, named{"z.zip", little})
	st := held{memstore.New(), "zeros", make(chan struct{})}
	d, err := reassemble.New(st.Store, builtin.Registry()).Ingest(t.Context(), bytes.NewReader(outer), reassemble.Hint{Path: "o.tar"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetRef("o.tar", d.ID); err != nil {
		t.Fatal(err)
	}
	h := browse.Handler(reassemble.New(st, builtin.Registry()))
	get := func() (m browse.Map) {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest("GET", "/api/map", nil))
		if err := json.Unmarshal(r.Body.Bytes(), &m); err != nil || r.Code != 200 {
			t.Fatalf("%d %s %v", r.Code, r.Body, err)
		}
		return m
	}
	check := func(n *browse.MapNode, want string) {
		t.Helper()
		var got strings.Builder
		drawn(n, 0, &got)
		if got.String() != want {
			t.Errorf("%swant:\n%s", got.String(), want)
		}
	}
	var m browse.Map
	for range 10 {
		if m = get(); m.Draft != nil || m.Root != nil {
			break
		}
	}
	if m.Draft == nil || m.Root != nil || m.Left != 1 {
		t.Fatalf("%+v", m)
	}
	check(m.Draft, fmt.Sprintf(" %d/1\n o.tar %d/1 unread\n", len(outer), len(outer)))
	close(st.goOn)
	for m.Root == nil {
		m = get()
	}
	if m.Draft != nil {
		t.Error("a draft with the map")
	}
	check(m.Root, fmt.Sprintf(` %d/1
 o.tar %d/3 holds %d
  x.zip %d/2 holds 1000000
   in 500000/1 bytes
   zeros 500000/1 bytes
  y 500000/1 bytes
  z.zip %d/1 unread built
`, len(outer), len(outer), len(inner)+500_000+len(little), len(inner), len(little)))
}
