package browse_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/browse"
	"github.com/W-Floyd/go-reassemble/builtin"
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

// drawn is n as lines, each node's name, size and files, and what is said of how it is stored.
func drawn(n *browse.MapNode, depth int, out *strings.Builder) {
	fmt.Fprintf(out, "%s%s %d/%d", strings.Repeat(" ", depth), n.Name, n.Size, max(n.Files, 1))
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

// TestMap: the sizes of what is in refs, folders and containers are of the files unpacked, all the way
// down, a joined file is there in the place of its parts, and "." and ".." are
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
 391000/12
 r 386000/11
  two.tar 210000/5
   x.zip 150000/3 x2
    b.txt 100000/1 bytes
    lib 50000/1
     a.so 50000/1 bytes
    1 small 0/1
   a 60000/2
    .. 60000/2
     parts 60000/2
      w 60000/2
       p 30000/1 bytes
       q 30000/1 bytes
  one.tar 176000/6
   app 171000/5
    x.zip 150000/3 x2
     b.txt 100000/1 bytes
     lib 50000/1
      a.so 50000/1 bytes
     1 small 0/1
    y.tar.gz 21000/2
     y.tar 21000/2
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
 176000/6
 app 171000/5
  x.zip 150000/3 x2
   b.txt 100000/1 bytes
   lib 50000/1
    a.so 50000/1 bytes
   1 small 0/1
  y.tar.gz 21000/2
   y.tar 21000/2
    d 21000/2
     c.bin 20000/1 bytes
     1 small 1000/1
 1 small 5000/1
`},
				{"a folder in a container", url.Values{"id": {ids["r/two.tar"]}, "dir": {"a/../parts"}}, 200, `
parts 60000/2
 w 60000/2
  p 30000/1 bytes
  q 30000/1 bytes
`},
				{"a file", url.Values{"id": {ids["s/plain"]}}, 200, "\n 0/1\n"},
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
				if got.String() != tt.want[1:] {
					t.Errorf("%s:\n%swant:%s", tt.name, got.String(), tt.want)
				}
			}
		})
	}
}
