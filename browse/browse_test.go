package browse_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/browse"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestBrowse lists a ref, the archive it names, down through a compressed stream's content to
// its members, and reads a member's bytes whole and by range.
func TestBrowse(t *testing.T) {
	data := []byte(strings.Repeat("some bytes of a member, ", 400))
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	tw.WriteHeader(&tar.Header{Name: "dir/file.txt", Mode: 0o644, Size: int64(len(data))})
	tw.Write(data)
	tw.Close()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(tb.Bytes())
	zw.Close()
	for _, tt := range []struct {
		name string
		b    []byte
	}{
		{"r.tar", tb.Bytes()},
		{"r.tar.gz", gz.Bytes()},
	} {
		t.Run(tt.name, func(t *testing.T) { browseOne(t, tt.name, tt.b, data) })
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

func browseOne(t *testing.T, name string, archive, data []byte) {
	st := memstore.New()
	a := reassemble.New(st, builtin.Registry())
	defer a.Close()
	d, err := a.Ingest(context.Background(), bytes.NewReader(archive), reassemble.Hint{Path: name})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetRef("release", d.ID); err != nil {
		t.Fatal(err)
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
	var refs []browse.Ref
	json.Unmarshal(get("/api/refs", "", 200), &refs)
	if len(refs) != 1 || refs[0].Name != "release" || refs[0].ID != d.ID.String() || refs[0].Size != int64(len(archive)) {
		t.Fatalf("refs %+v", refs)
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
	// Search, once indexing is done: every word, case ignored, anywhere in the path from the
	// ref.
	var res browse.Results
	for !res.Done {
		json.Unmarshal(get("/api/search?q=x", "", 200), &res)
	}
	for _, tt := range []struct {
		q    string
		hits int
	}{
		{"FILE.txt", 1},
		{"release dir", 1},
		{"file.txt nothing", 0},
		// By digest: the member's id, whole or its start; a digest no object has.
		{m, 1},
		{m[:12], 1},
		{"md5:" + strings.Repeat("0", 32), 0},
	} {
		json.Unmarshal(get("/api/search?q="+url.QueryEscape(tt.q), "", 200), &res)
		if len(res.Hits) != tt.hits {
			t.Fatalf("search %q: %+v", tt.q, res)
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
	// The plan reaches the member, stored as a blob, through each recipe to it; at depth 1,
	// only the root's inputs, unexpanded.
	var plan browse.PlanNode
	json.Unmarshal(get("/api/objects/"+d.ID.String()+"/plan?depth=64", "", 200), &plan)
	if plan.Source != "recipe" || plan.Op == "" || !reaches(&plan, m, "blob") {
		t.Errorf("plan %+v: no blob %s in it", plan, m)
	}
	plan = browse.PlanNode{}
	json.Unmarshal(get("/api/objects/"+d.ID.String()+"/plan?depth=1", "", 200), &plan)
	if len(plan.Inputs) == 0 || slices.ContainsFunc(plan.Inputs, func(in browse.PlanInput) bool { return in.Step != nil }) {
		t.Errorf("plan at depth 1: %+v", plan)
	}
	get("/api/search", "", 422)
	get("/api/objects/"+strings.Repeat("0", 64), "", 404)
	get("/api/objects/nothex", "", 400)
	if !bytes.Contains(get("/", "", 200), []byte("alpinejs")) {
		t.Error("no page at /")
	}
}
