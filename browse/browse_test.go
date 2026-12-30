package browse_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/browse"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestBrowse lists a ref, the archive it names, down through a compressed stream's content to
// its members, and reads a member's bytes whole and by range.
func TestBrowse(t *testing.T) {
	// Large enough to be packed (DefaultDeltaMin) and found by content.
	data := make([]byte, 64<<10)
	r := rand.New(rand.NewPCG(1, 2))
	for i := range data {
		data[i] = byte(r.Uint32())
	}
	tarOf := func(data []byte) []byte {
		var tb bytes.Buffer
		tw := tar.NewWriter(&tb)
		tw.WriteHeader(&tar.Header{Name: "dir/file.txt", Mode: 0o644, Size: int64(len(data))})
		tw.Write(data)
		tw.Close()
		return tb.Bytes()
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(tarOf(data))
	zw.Close()
	// The same size: both signed, so each finds the other by content.
	edited := slices.Clone(data)
	copy(edited[30000:], "an edit")
	for _, tt := range []struct {
		name  string
		b     []byte
		later []byte // a later release, ref v2, which pack makes the member a delta of
	}{
		{"r.tar", tarOf(data), nil},
		{"r.tar.gz", gz.Bytes(), nil},
		{"r.tar, then a later release", tarOf(data), tarOf(edited)},
	} {
		for _, st := range []string{"mem", "fs"} {
			t.Run(st+"/"+tt.name, func(t *testing.T) { browseOne(t, newStore(t, st), tt.b, tt.later, data) })
		}
	}
}

// reaches is whether p's plan holds id, had as source.
func reaches(p *browse.PlanNode, id, source string) bool {
	if p.ID == id && p.Source == source {
		return true
	}
	for _, in := range p.Inputs {
		if in.Step != nil && reaches(in.Step, id, source) {
			return true
		}
	}
	return false
}

// newStore is a store of kind, mem or fs: browse reads fsstore's member index, and memstore's
// computed from its recipes.
func newStore(t *testing.T, kind string) reassemble.Store {
	if kind == "mem" {
		return memstore.New()
	}
	s, err := fsstore.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return &apart{Store: s, t: t}
}

// apart fails a read made while a search of the index is open: on as many cores as there are
// such searches, each waits for a connection another holds.
type apart struct {
	*fsstore.Store
	t    *testing.T
	open atomic.Bool
}

func (s *apart) check(what string) {
	if s.open.Load() {
		s.t.Errorf("%s within a search of the index", what)
	}
}

func (s *apart) MembersMatching(q reassemble.MemberQuery, fn func(reassemble.Membership) bool) error {
	s.open.Store(true)
	defer s.open.Store(false)
	return s.Store.MembersMatching(q, fn)
}

func (s *apart) RefsMatching(sub string, fn func(string, reassemble.Hash) bool) error {
	s.open.Store(true)
	defer s.open.Store(false)
	return s.Store.RefsMatching(sub, fn)
}

func (s *apart) Parents(h reassemble.Hash) ([]reassemble.Hash, error) {
	s.check("Parents")
	return s.Store.Parents(h)
}

func (s *apart) Recipes(h reassemble.Hash) ([]*reassemble.Recipe, error) {
	s.check("Recipes")
	return s.Store.Recipes(h)
}

func (s *apart) BlobSize(h reassemble.Hash) (int64, error) {
	s.check("BlobSize")
	return s.Store.BlobSize(h)
}

func browseOne(t *testing.T, st reassemble.Store, archive, later, data []byte) {
	a := reassemble.New(st, builtin.Registry())
	defer a.Close()
	ctx := context.Background()
	d, err := a.Ingest(ctx, bytes.NewReader(archive), reassemble.Hint{Path: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetRef("release", d.ID); err != nil {
		t.Fatal(err)
	}
	refs := 1
	if later != nil {
		d2, err := a.Ingest(ctx, bytes.NewReader(later), reassemble.Hint{Path: "r"})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetRef("v2", d2.ID); err != nil {
			t.Fatal(err)
		}
		if rep, err := a.Pack(ctx); err != nil || rep.Deltas != 1 {
			t.Fatalf("pack: %+v, %v", rep, err)
		}
		refs++
	}
	srv := httptest.NewServer(browse.Handler(a))
	defer srv.Close()
	get := func(path, rng string, want int) []byte {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if rng != "" {
			req.Header.Set("Range", rng)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != want {
			t.Fatalf("%s: %d %s, want %d", path, res.StatusCode, b, want)
		}
		return b
	}
	var rd browse.RefDir
	json.Unmarshal(get("/api/refs", "", 200), &rd)
	if rs := rd.Refs; len(rs) != refs || len(rd.Dirs) != 0 || rs[0].Name != "release" || rs[0].ID != d.ID.String() || rs[0].Size != int64(len(archive)) {
		t.Fatalf("refs %+v", rd)
	}
	// A gzip's one member is its stream, whose members are its content's.
	var o browse.Object
	for id := d.ID.String(); ; id = o.Members[0].ID {
		json.Unmarshal(get("/api/objects/"+id, "", 200), &o)
		if len(o.Members) != 1 {
			t.Fatalf("object %+v", o)
		}
		if o.Members[0].Path == "dir/file.txt" {
			break
		}
		if id != d.ID.String() {
			t.Fatalf("object %+v", o)
		}
	}
	if o.Members[0].Size != int64(len(data)) {
		t.Fatalf("object %+v", o)
	}
	m := o.Members[0].ID
	for _, tt := range []struct {
		rng  string
		code int
		want []byte
	}{
		{"", 200, data},
		{"bytes=100-199", 206, data[100:200]},
		{fmt.Sprintf("bytes=%d-", len(data)-7), 206, data[len(data)-7:]},
	} {
		if got := get("/api/objects/"+m+"/content?name=file.txt", tt.rng, tt.code); !bytes.Equal(got, tt.want) {
			t.Errorf("range %q: %d bytes, not the member's", tt.rng, len(got))
		}
	}
	// Search: every word, case ignored, anywhere in the path from the ref, one in the hit's
	// own name; a hit an object, so another ref to the archive adds paths but no hits.
	if err := st.SetRef("zcopy", d.ID); err != nil {
		t.Fatal(err)
	}
	var res browse.Results
	json.Unmarshal(get("/api/search?distinct=false&q=file.txt", "", 200), &res)
	if len(res.Hits) != refs+1 || !slices.ContainsFunc(res.Hits, func(h browse.Hit) bool { return strings.HasPrefix(h.Path, "zcopy/") }) {
		t.Fatalf("every path of file.txt: %+v", res.Hits)
	}
	for _, tt := range []struct {
		q    string
		hits int
	}{
		{"FILE.txt", refs},
		{"release dir", 1},
		{"file.txt nothing", 0},
		// Filters on the hit: its size (64 KiB), extension and ref.
		{"file.txt size:65536", refs},
		{"file.txt size:60K..1M", refs},
		{"file.txt size:>=64KiB", refs},
		{"file.txt size:<=64k", refs},
		{"file.txt size:>64k", 0},
		{"file.txt size:<1k", 0},
		{"ext:TXT", refs},
		{"dir ext:png", 0},
		{"in:release file", 1},
		{"in:nope file", 0},
		// Negated: what a word or term matches is left out.
		{"file.txt -nothing", refs},
		{"file.txt -DIR", 0},
		{"file.txt -ext:txt", 0},
		{"file.txt -ext:png", refs},
		{"file.txt -size:64k", 0},
		{"file.txt -size:>1M", refs},
		{"file.txt -in:v2", 1},
		{"size:64k -ext:png -in:v2", 1},
		// A regular expression on the hit's own name, case kept; required text finds it.
		{`re:file\.txt$`, refs},
		{`re:^dir/f.le`, refs},
		{"re:FILE", 0},
		{"re:(?i)FILE", refs},
		{`file.txt -re:txt$`, 0},
		{`re:^d(ir|xx)/`, refs},
		// By digest: the member's id, whole or its start; a digest no object has.
		{m, 1},
		{m[:12], 1},
		{"md5:" + strings.Repeat("0", 32), 0},
	} {
		json.Unmarshal(get("/api/search?q="+url.QueryEscape(tt.q), "", 200), &res)
		if len(res.Hits) != tt.hits {
			t.Fatalf("search %q: %+v", tt.q, res)
		}
		// A hit a page gives the same hits in the same order.
		for i := 0; ; i++ {
			var page browse.Results
			json.Unmarshal(get(fmt.Sprintf("/api/search?limit=1&offset=%d&q=%s", i, url.QueryEscape(tt.q)), "", 200), &page)
			if i == len(res.Hits) {
				if len(page.Hits) != 0 || page.More {
					t.Fatalf("search %q past its %d hits: %+v", tt.q, i, page)
				}
				break
			}
			if len(page.Hits) != 1 || page.Hits[0].Path != res.Hits[i].Path || page.More != (i+1 < len(res.Hits)) {
				t.Fatalf("search %q, hit %d alone: %+v; of all, %+v", tt.q, i, page, res.Hits[i])
			}
		}
		if tt.hits == 0 {
			continue
		}
		h := res.Hits[0]
		if !strings.HasPrefix(h.Path, "release/") || !strings.HasSuffix(h.Path, "/dir/file.txt") || h.ID != m ||
			h.Trail[0].ID != d.ID.String() || h.Trail[len(h.Trail)-1].ID != m {
			t.Errorf("search %q: %+v", tt.q, h)
		}
	}
	// The plan reaches the member through each recipe to it; at depth 1,
	// only the root's inputs, unexpanded.
	var plan browse.PlanNode
	json.Unmarshal(get("/api/objects/"+d.ID.String()+"/plan?depth=64", "", 200), &plan)
	had := "blob"
	if later != nil {
		had = "recipe" // a delta of the later release's
	}
	if plan.Source != "recipe" || plan.Op == "" || !reaches(&plan, m, had) {
		t.Errorf("plan %+v: no %s %s in it", plan, had, m)
	}
	plan = browse.PlanNode{}
	json.Unmarshal(get("/api/objects/"+d.ID.String()+"/plan?depth=1", "", 200), &plan)
	if len(plan.Inputs) == 0 || slices.ContainsFunc(plan.Inputs, func(in browse.PlanInput) bool { return in.Step != nil }) {
		t.Errorf("plan at depth 1: %+v", plan)
	}
	// A delta's inputs are its base, held at the later release's path, and its patch.
	if later != nil {
		plan = browse.PlanNode{}
		json.Unmarshal(get("/api/objects/"+m+"/plan", "", 200), &plan)
		if len(plan.Inputs) != 2 || plan.Inputs[0].Role != "base" || plan.Inputs[1].Role != "patch" ||
			len(plan.Inputs[0].Paths) != 1 || !strings.HasPrefix(plan.Inputs[0].Paths[0], "v2/") || plan.Inputs[1].PathCount != 0 ||
			len(plan.Paths) != 2 || !strings.HasPrefix(plan.Paths[0], "release/") || !strings.HasPrefix(plan.Paths[1], "zcopy/") {
			t.Errorf("delta's plan: %+v", plan)
		}
	}
	get("/api/search", "", 422)
	get("/api/search?q=size:abc", "", 422)
	get("/api/search?q=in:release", "", 422)
	get("/api/search?q=-ext:png", "", 422)
	get("/api/search?q=re:%5B", "", 422)
	get("/api/search?q=file.txt%20-size:abc", "", 422)
	get("/api/objects/"+strings.Repeat("0", 64), "", 404)
	get("/api/objects/nothex", "", 400)
	if !bytes.Contains(get("/", "", 200), []byte("alpinejs")) {
		t.Error("no page at /")
	}
}

// TestRefDirs lists refs a level at a time, by fsstore's index and by every ref's name
// elsewhere: a name both a ref and a folder is listed as both.
func TestRefDirs(t *testing.T) {
	names := []string{"a", "a/b", "a/c/d", "a/c/e", "a/c0", "a/c/f/g", "b/x", "b/y/z", "top"}
	tests := []struct {
		prefix     string
		dirs, refs []string
	}{
		{"", []string{"a", "b"}, []string{"a", "top"}},
		{"a/", []string{"c"}, []string{"a/b", "a/c0"}},
		{"a/c/", []string{"f"}, []string{"a/c/d", "a/c/e"}},
		{"a/c", []string{"f"}, []string{"a/c/d", "a/c/e"}},
		{"b/", []string{"y"}, []string{"b/x"}},
		{"none/", nil, nil},
	}
	for _, sname := range []string{"mem", "fs"} {
		st := newStore(t, sname)
		a := reassemble.New(st, builtin.Registry())
		defer a.Close()
		d, err := a.Ingest(context.Background(), strings.NewReader("hello"), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			if err := st.SetRef(n, d.ID); err != nil {
				t.Fatal(err)
			}
		}
		srv := httptest.NewServer(browse.Handler(a))
		defer srv.Close()
		for _, tt := range tests {
			t.Run(sname+"/"+tt.prefix, func(t *testing.T) {
				res, err := http.Get(srv.URL + "/api/refs?prefix=" + url.QueryEscape(tt.prefix))
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				var rd browse.RefDir
				if err := json.NewDecoder(res.Body).Decode(&rd); err != nil {
					t.Fatal(err)
				}
				var refs []string
				for _, r := range rd.Refs {
					refs = append(refs, r.Name)
					if r.Size != 5 {
						t.Fatalf("%s: size %d", r.Name, r.Size)
					}
				}
				if !slices.Equal(rd.Dirs, append([]string{}, tt.dirs...)) || !slices.Equal(refs, tt.refs) {
					t.Fatalf("dirs %q refs %q, want %q %q", rd.Dirs, refs, tt.dirs, tt.refs)
				}
			})
		}
	}
}

// TestDistinct finds one object under two names in a tar: one hit by default, a hit a path
// with distinct=false.
func TestDistinct(t *testing.T) {
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	for _, n := range []string{"a/one.txt", "b/two.txt"} {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: 5})
		tw.Write([]byte("same\n"))
	}
	tw.Close()
	for _, kind := range []string{"mem", "fs"} {
		st := newStore(t, kind)
		a := reassemble.New(st, builtin.Registry())
		defer a.Close()
		d, err := a.Ingest(context.Background(), bytes.NewReader(tb.Bytes()), reassemble.Hint{Path: "r.tar"})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetRef("r", d.ID); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(browse.Handler(a))
		defer srv.Close()
		for _, tt := range []struct {
			q    string
			hits int
		}{
			{"q=txt", 1},
			{"q=txt&distinct=true", 1},
			{"q=txt&distinct=false", 2},
			{"q=one%20two", 0},
		} {
			res, err := http.Get(srv.URL + "/api/search?" + tt.q)
			if err != nil {
				t.Fatal(err)
			}
			var r browse.Results
			json.NewDecoder(res.Body).Decode(&r)
			res.Body.Close()
			if len(r.Hits) != tt.hits {
				t.Errorf("%s %s: %+v", kind, tt.q, r.Hits)
			}
		}
	}
}

// Empty files are listed and found, but have no ID to follow: each is its path alone, however
// many a search finds, and the empty object is nowhere.
func TestEmptyFiles(t *testing.T) {
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	for n, data := range map[string]string{"a/keep.txt": "", "b/keep.txt": "", "c/full.txt": "full\n"} {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(data))})
		io.WriteString(tw, data)
	}
	tw.Close()
	for _, kind := range []string{"mem", "fs"} {
		st := newStore(t, kind)
		a := reassemble.New(st, builtin.Registry())
		defer a.Close()
		d, err := a.Ingest(context.Background(), bytes.NewReader(tb.Bytes()), reassemble.Hint{Path: "r.tar"})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetRef("r", d.ID); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(browse.Handler(a))
		defer srv.Close()
		get := func(path string, v any) {
			t.Helper()
			res, err := http.Get(srv.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if err := json.NewDecoder(res.Body).Decode(v); err != nil || res.StatusCode != http.StatusOK {
				t.Fatalf("%s %s: %s, %v", kind, path, res.Status, err)
			}
		}
		var o browse.Object
		get("/api/objects/"+d.ID.String(), &o)
		for _, m := range o.Members {
			if empty := strings.Contains(m.Path, "keep"); empty != (m.ID == "" && m.Size == 0) {
				t.Errorf("%s: member %+v", kind, m)
			}
		}
		if len(o.Members) != 3 {
			t.Errorf("%s: members %+v, want 3", kind, o.Members)
		}
		for q, want := range map[string]int{"keep": 2, "txt": 3, "size:0": 2, "size:%3E0+txt": 1, st.Identity().Sum(nil).String(): 1} {
			var r browse.Results
			get("/api/search?q="+q, &r)
			if len(r.Hits) != want {
				t.Errorf("%s: %s finds %+v, want %d", kind, q, r.Hits, want)
			}
		}
		if ms, err := st.(reassemble.MemberIndex).MembershipsOf(st.Identity().Sum(nil)); err != nil || len(ms) != 2 {
			t.Errorf("%s: the empty object is at %v, %v", kind, ms, err)
		}
	}
}

// sparsePart is raw's blocks from from to to as a part of it split to be flashed.
func sparsePart(raw []byte, from, to int) []byte {
	const bs = 4096
	le := binary.LittleEndian
	var body []byte
	chunks := uint32(0)
	add := func(kind uint16, blocks int, data []byte) {
		if blocks == 0 {
			return
		}
		chunks++
		body = le.AppendUint32(le.AppendUint16(body, kind), uint32(blocks)<<16)
		body = le.AppendUint16(body, uint16(blocks>>16))
		body = append(le.AppendUint32(body, uint32(12+len(data))), data...)
	}
	add(0xcac3, from/bs, nil)
	add(0xcac1, (to-from)/bs, raw[from:to])
	add(0xcac3, (len(raw)-to)/bs, nil)
	h := []byte{0x3a, 0xff, 0x26, 0xed, 1, 0, 0, 0, 28, 0, 12, 0}
	for _, v := range []uint32{bs, uint32(len(raw) / bs), chunks, 0} {
		h = le.AppendUint32(h, v)
	}
	return append(h, body...)
}

// TestSearchJoined: what a joined file holds is found under each ref that holds all its parts,
// and under none that holds only its first.
func TestSearchJoined(t *testing.T) {
	const part = 1 << 20 // a smaller gap before a part is not taken for where it goes
	rnd := func(seed byte, n int) []byte {
		b := make([]byte, n)
		rand.NewChaCha8([32]byte{seed}).Read(b)
		return b
	}
	image := func(second string, seed byte) []byte {
		b := tarred(t, named{"first.bin", rnd(1, 1_500_000)}, named{second, rnd(seed, 1_000_000)})
		return append(b, make([]byte, 3*part-len(b))...)
	}
	split := func(raw []byte) []byte {
		var fs []named
		for i := range 3 {
			fs = append(fs, named{fmt.Sprintf("s.img_sparsechunk.%d", i), sparsePart(raw, i*part, (i+1)*part)})
		}
		return zipped(t, fs...)
	}
	one, two := image("one.bin", 2), image("two.bin", 3)
	whole := zipped(t, named{"p.bin", rnd(4, 30_000)}, named{"q.bin", rnd(5, 30_000)})
	refs := []named{
		{"r/one.zip", split(one)},
		{"r/two.zip", split(two)},
		{"r/again.tar", tarred(t, named{"in/one.zip", split(one)}, named{"other", rnd(6, 5000)})},
		{"r/first.zip", zipped(t, named{"s.img_sparsechunk.0", sparsePart(one, 0, part)}, named{"other", rnd(7, 5000)})},
		{"loose/w.001", whole[:40_000]},
		{"loose/w.002", whole[40_000:]},
		{"apart/w.001", whole[:40_000]},
	}
	const inOne, inTwo, inAgain = "r/one.zip/s.img_sparsechunk.0/unsparsed/s.img/", "r/two.zip/s.img_sparsechunk.0/unsparsed/s.img/", "r/again.tar/in/one.zip/s.img_sparsechunk.0/unsparsed/s.img/"
	for _, kind := range []string{"mem", "fs"} {
		t.Run(kind, func(t *testing.T) {
			st := newStore(t, kind)
			a := reassemble.New(st, builtin.Registry())
			defer a.Close()
			for _, r := range refs {
				d, err := a.Ingest(t.Context(), bytes.NewReader(r.data), reassemble.Hint{Path: r.name})
				if err != nil {
					t.Fatal(err)
				}
				if err := st.SetRef(r.name, d.ID); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := a.JoinParts(t.Context()); err != nil {
				t.Fatal(err)
			}
			h := browse.Handler(a)
			for _, tt := range []struct {
				q    string
				want []string
			}{
				{"one.bin", []string{inAgain + "one.bin", inOne + "one.bin"}},
				{"two.bin", []string{inTwo + "two.bin"}},
				{"first.bin", []string{inAgain + "first.bin", inOne + "first.bin", inTwo + "first.bin"}},
				{"in:r/one one.bin", []string{inOne + "one.bin"}},
				{reassemble.DefaultHash.Sum(rnd(3, 1_000_000)).String(), []string{inTwo + "two.bin"}},
				{"p.bin", []string{"loose/w.001/w/p.bin"}},
			} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest("GET", "/api/search?distinct=false&q="+url.QueryEscape(tt.q), nil))
				var res browse.Results
				if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, h := range res.Hits {
					got = append(got, h.Path)
				}
				slices.Sort(got)
				if !slices.Equal(got, tt.want) {
					t.Errorf("search %q:\n got %q\nwant %q", tt.q, got, tt.want)
				}
			}
		})
	}
}
